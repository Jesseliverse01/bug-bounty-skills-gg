#!/usr/bin/env python3
"""Coverage lane A: hypothesis, peer_review, dupe_predict.

Real behaviour only: temp files on disk, CLI mains called in-process
with captured stdout/stderr, scoring branches asserted on exact
outputs. No network. The one dependency substitution is pointing
hypothesis at a tiny local dupe corpus (or at no corpus) so ranking
tests stay fast and deterministic instead of indexing every skill.
Run: python3 -m unittest machine.tests.test_coverage_lane_a
"""

import contextlib
import csv
import gzip
import hashlib
import io
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

MACHINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(MACHINE))

import dupe_predict  # noqa: E402
import hypothesis  # noqa: E402
import peer_review  # noqa: E402
from scopeguard import Scope  # noqa: E402


def capture(func, *args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), \
            contextlib.redirect_stderr(err):
        rc = func(*args)
    return rc, out.getvalue(), err.getvalue()


def check_map(result):
    return {c["check"]: c for c in result["checks"]}


# ------------------------------------------------------------ hypothesis

class HypothesisScoringTests(unittest.TestCase):
    def setUp(self):
        # Signal-only dupe scoring unless a test installs a corpus.
        patcher = mock.patch.object(hypothesis, "dupe_predict", None)
        patcher.start()
        self.addCleanup(patcher.stop)
        saved = dict(hypothesis._SEMANTIC_CACHE)
        hypothesis._SEMANTIC_CACHE.clear()
        self.addCleanup(lambda: (hypothesis._SEMANTIC_CACHE.clear(),
                                 hypothesis._SEMANTIC_CACHE.update(saved)))

    def test_num_and_clamp(self):
        self.assertEqual(hypothesis._num(3, 9), 3.0)
        self.assertEqual(hypothesis._num(True, 9), 9.0)  # bool is not a number
        self.assertEqual(hypothesis._num(" High ", 9), 8.0)
        self.assertEqual(hypothesis._num("$1,250.5", 9), 1250.5)
        self.assertEqual(hypothesis._num("not-a-number", 9), 9)
        self.assertEqual(hypothesis._num(None, 9), 9)
        self.assertEqual(hypothesis._num([1], 9), 9)
        self.assertEqual(hypothesis._clamp(-2), 0.0)
        self.assertEqual(hypothesis._clamp(42), 10.0)
        self.assertEqual(hypothesis._clamp(5, 1, 4), 4)

    def test_value_score_buckets_and_labels(self):
        cases = [({"value_at_risk": "critical"}, 10.0),
                 ({"value_at_risk": "low"}, 2.0),
                 ({"value": 50}, 2.0),
                 ({"value_at_risk": 999}, 4.0),
                 ({"value_at_risk": 9_999}, 6.0),
                 ({"value_at_risk": 99_999}, 8.0),
                 ({"value_at_risk": 999_999}, 9.0),
                 ({"value_at_risk": 5_000_000}, 10.0),
                 ({"value_at_risk": -5}, 4.0),
                 ({"value_at_risk": "garbage"}, 4.0),
                 ({}, 4.0)]
        for item, want in cases:
            with self.subTest(item=item):
                self.assertEqual(hypothesis.value_score(item), want)

    def test_boundary_score_auth_and_roles(self):
        self.assertEqual(hypothesis.boundary_score({"auth": "none"}), 10)
        self.assertEqual(hypothesis.boundary_score({"auth": "USER"}), 8)
        self.assertEqual(hypothesis.boundary_score({"auth": "owner"}), 3)
        self.assertEqual(hypothesis.boundary_score({"auth": "partner"}), 6)
        self.assertEqual(hypothesis.boundary_score({}), 6)
        three_roles = {"auth": "admin", "roles": ["a", "b", "c"]}
        self.assertEqual(hypothesis.boundary_score(three_roles), 5)
        two_roles = {"auth": "admin", "roles": ["a", "b"]}
        self.assertEqual(hypothesis.boundary_score(two_roles), 4)
        # role bonus clamps at the ceiling
        capped = {"auth": "public", "roles": ["a", "b", "c", "d"]}
        self.assertEqual(hypothesis.boundary_score(capped), 10)
        self.assertEqual(
            hypothesis.boundary_score({"auth": "user", "roles": "admin"}), 8)

    def test_freshness_score_buckets(self):
        self.assertEqual(hypothesis.freshness_score({"forgotten": True}), 9.0)
        for days, want in ((0, 9.0), (14, 9.0), (15, 6.0), (90, 6.0),
                           (91, 4.0), (365, 4.0), (366, 8.0)):
            with self.subTest(days=days):
                self.assertEqual(hypothesis.freshness_score(
                    {"freshness_days": days}), want)
        self.assertEqual(
            hypothesis.freshness_score({"last_seen_days": 3}), 9.0)
        self.assertEqual(hypothesis.freshness_score({}), 4.0)
        self.assertEqual(
            hypothesis.freshness_score({"freshness_days": "soon"}), 4.0)

    def test_effort_score_hours_and_labels(self):
        for hours, want in ((0.5, 2.0), (1, 2.0), (4, 4.0), (12, 6.0),
                            (40, 9.0)):
            with self.subTest(hours=hours):
                self.assertEqual(hypothesis.effort_score(
                    {"effort_hours": hours}), want)
        self.assertEqual(hypothesis.effort_score({"effort": "low"}), 2.0)
        self.assertEqual(hypothesis.effort_score({"effort": "critical"}), 10.0)
        self.assertEqual(hypothesis.effort_score({}), 5.0)
        self.assertEqual(hypothesis.effort_score({"effort": "huge"}), 5)

    def test_item_text_and_match_rules(self):
        item = {"name": "Invoice API", "kind": "endpoint",
                "signals": ["Tenant", 42], "tags": "export",
                "roles": ["support"], "notes": "object id in path"}
        text = hypothesis.item_text(item)
        for needle in ("invoice api", "endpoint", "tenant", "42",
                       "export", "support", "object id"):
            self.assertIn(needle, text)
        classes = [r[0] for r in hypothesis.match_rules(item)]
        self.assertIn("broken-access-control", classes)
        # explicit class matches even with no keyword present
        explicit = {"name": "plain thing", "classes": [" SSRF ", ""]}
        self.assertEqual([r[0] for r in hypothesis.match_rules(explicit)],
                         ["ssrf"])
        self.assertEqual(hypothesis.match_rules({"name": "plain thing"}), [])

    def test_dupe_risk_explicit_and_signal_only(self):
        risk, reasons, neighbours = hypothesis.dupe_risk_estimate(
            {"name": "x", "dupe_risk": 99})
        self.assertEqual((risk, reasons, neighbours),
                         (10.0, ["explicit dupe_risk"], []))
        risk, reasons, _ = hypothesis.dupe_risk_estimate(
            {"name": "known pattern, audited fork of template",
             "signals": ["new feature"]})
        self.assertEqual(risk, 10.0)  # 5 +3 +2 +2 +1 -2 = 11, clamped
        self.assertIn("known pattern (+3)", reasons)
        self.assertIn("new feature (-2)", reasons)
        risk, reasons, _ = hypothesis.dupe_risk_estimate(
            {"name": "forgotten corner", "forgotten": True})
        self.assertEqual(risk, 3.0)  # forgotten needle -1 and flag -1
        self.assertIn("forgotten surface (-1)", reasons)
        risk, reasons, neighbours = hypothesis.dupe_risk_estimate(
            {"name": "quiet corner"})
        self.assertEqual(risk, 5.0)
        self.assertEqual(reasons, ["no dupe signals, neutral prior"])
        self.assertEqual(neighbours, [])

    def test_semantic_dupe_cache_failure_and_blend(self):
        docs = [{"id": "known-idor", "title": "idor invoice",
                 "source": "test",
                 "text": "idor invoice object id missing authorization "
                         "attacker reads victim record"}]
        calls = []

        def predict(text, index=None, top=5):
            calls.append(text)
            return dupe_predict.predict(text, docs=docs, top=top)

        fake = types.SimpleNamespace(
            predict=predict, default_index=lambda: object())
        item = {"name": "invoice object id missing authorization",
                "signals": ["victim record"]}
        with mock.patch.object(hypothesis, "dupe_predict", fake):
            first = hypothesis.semantic_dupe(item)
            second = hypothesis.semantic_dupe(item)
            self.assertIs(first, second)          # served from cache
            self.assertEqual(len(calls), 1)
            self.assertEqual(first["neighbours"][0]["id"], "known-idor")
            risk, reasons, neighbours = hypothesis.dupe_risk_estimate(item)
            self.assertGreaterEqual(risk, 5.0)    # semantic only raises
            self.assertTrue(any("semantic neighbour known-idor" in r
                                for r in reasons))
            self.assertEqual(neighbours[0]["id"], "known-idor")

        def boom(text, index=None, top=5):
            raise RuntimeError("corpus gone")

        broken = types.SimpleNamespace(
            predict=boom, default_index=lambda: object())
        hypothesis._SEMANTIC_CACHE.clear()
        with mock.patch.object(hypothesis, "dupe_predict", broken):
            self.assertIsNone(hypothesis.semantic_dupe(item))
            # failure is cached too: second call still None, no raise
            self.assertIsNone(hypothesis.semantic_dupe(item))
            risk, reasons, neighbours = hypothesis.dupe_risk_estimate(item)
            self.assertEqual(risk, 5.0)
            self.assertEqual(neighbours, [])

    def test_score_components_boosts_total_and_band(self):
        rule = next(r for r in hypothesis.RULES
                    if r[0] == "broken-access-control")
        item = {"name": "invoice invariant accounting",
                "signals": ["recently changed", "incident"],
                "auth": "user", "value_at_risk": 100_000,
                "state_complexity": 6, "chain_potential": "high",
                "freshness_days": 100, "effort_hours": 2,
                "dupe_risk": 3}
        comps = hypothesis.score_components(item, rule)
        self.assertEqual(comps["value_at_risk"], 9.0)
        self.assertEqual(comps["state_complexity"], 7.0)   # 6 + invariant
        self.assertEqual(comps["freshness"], 6.0)          # 4 + changed
        self.assertEqual(comps["chain_potential"], 9.0)    # high 8 + incident
        self.assertEqual(comps["payable_class"], 9.0)
        self.assertEqual(comps["dupe_risk_inverse"], 7.0)
        self.assertEqual(comps["effort_inverse"], 6.0)
        expected = round(sum(comps[k] * hypothesis.WEIGHTS[k]
                             for k in hypothesis.WEIGHTS) * 10, 2)
        self.assertEqual(hypothesis.total_score(comps), expected)
        self.assertAlmostEqual(sum(hypothesis.WEIGHTS.values()), 1.0)
        for score, want in ((100, "critical-candidate"),
                            (75, "critical-candidate"),
                            (74.9, "high-candidate"), (60, "high-candidate"),
                            (45, "worth-a-look"), (44.9, "park"),
                            (0, "park")):
            with self.subTest(score=score):
                self.assertEqual(hypothesis.band(score), want)


class HypothesisStructureTests(unittest.TestCase):
    def test_no_code_and_unparseable(self):
        self.assertEqual(hypothesis.structure_analysis({"name": "x"}),
                         {"delta": 0.0, "reasons": [], "signals": {}})
        self.assertEqual(
            hypothesis.structure_analysis({"code": "   "})["delta"], 0.0)
        bad = hypothesis.structure_analysis(
            {"language": "python", "code": "def broken(:"})
        self.assertEqual(bad["delta"], 0.0)
        self.assertIn("unparseable", bad["reasons"][0])

    def test_python_unguarded_external_recursive_fanout(self):
        code = ("def withdraw(amount):\n"
                "    send_external(amount)\n"
                "    vault.balance -= amount\n"
                "    return withdraw(amount)\n")
        result = hypothesis.structure_analysis(
            {"language": "py", "code": code})
        self.assertEqual(result["signals"]["language"], "python")
        self.assertEqual(result["signals"]["functions"], 1)
        joined = " ".join(result["reasons"])
        self.assertIn("no auth check", joined)
        self.assertIn("external call before the last state write", joined)
        self.assertIn("recursive self-call", joined)
        self.assertEqual(result["delta"], 8.0)  # 4 + 3 + 1

        calls = "\n".join(f"    step{i}()" for i in range(9))
        wide = hypothesis.structure_analysis(
            {"language": "python",
             "code": f"def orchestrate():\n{calls}\n"})
        self.assertEqual(wide["signals"]["max_fan_out"], 9)
        self.assertIn("fan-out 9", " ".join(wide["reasons"]))

    def test_python_guarded_near_far_and_compare_auth(self):
        near = hypothesis.structure_analysis({"language": "python", "code": (
            "def save_it(record):\n"
            "    if record.owner == current:\n"
            "        db.save(record)\n")})
        self.assertEqual(near["delta"], -3.0)
        self.assertIn("auth check sits 1 line(s)", near["reasons"][0])

        filler = "\n".join(f"    x{i} = {i}" for i in range(8))
        far = hypothesis.structure_analysis({"language": "python", "code": (
            "def save_it(record):\n"
            "    check_owner(record)\n"
            f"{filler}\n"
            "    db.save(record)\n")})
        self.assertEqual(far["delta"], 1.0)
        self.assertIn("proximity is weak", far["reasons"][0])

        subscript = hypothesis.structure_analysis(
            {"language": "python", "code": (
                "async def put(key, value):\n"
                "    store[key] = value\n")})
        self.assertEqual(subscript["delta"], 4.0)
        self.assertIn("attribute/subscript assignment",
                      subscript["reasons"][0])

    def test_javascript_branches(self):
        unguarded = hypothesis.structure_analysis(
            {"language": "javascript", "code": (
                "function withdraw(req) {\n"
                "  fetch(callbackUrl);\n"
                "  db.account.update({balance: 0});\n"
                "  return withdraw(req);\n"
                "}\n"
                "app.post('/withdraw', handler);\n")})
        joined = " ".join(unguarded["reasons"])
        self.assertIn("no auth check", joined)
        self.assertIn("external call before the last state write", joined)
        self.assertIn("recursive self-call", joined)
        self.assertIn("route POST handler lists no auth middleware", joined)
        self.assertEqual(unguarded["signals"]["language"], "javascript")

        guarded = hypothesis.structure_analysis(
            {"language": "ts", "code": (
                "app.post('/withdraw', requireLogin, async (req, res) => {\n"
                "  checkOwner(req.user);\n"
                "  await db.account.update({balance: 0});\n"
                "});\n")})
        self.assertLess(guarded["delta"], 0)
        self.assertNotIn("no auth middleware", " ".join(guarded["reasons"]))

        filler = "\n".join(f"  const x{i} = {i};" for i in range(8))
        far = hypothesis.structure_analysis(
            {"language": "solidity", "code": (
                "function saveIt() {\n"
                "  checkOwner();\n"
                f"{filler}\n"
                "  balance = 0;\n"
                "}\n")})
        self.assertIn("proximity is weak", " ".join(far["reasons"]))

        calls = "\n".join(f"  step{i}();" for i in range(9))
        wide = hypothesis.structure_analysis(
            {"language": "js",
             "code": f"function orchestrate() {{\n{calls}\n}}\n"})
        self.assertGreaterEqual(wide["signals"]["max_fan_out"], 8)
        self.assertIn("fan-out", " ".join(wide["reasons"]))

    def test_language_guessing_and_delta_bounds(self):
        guessed_js = hypothesis.structure_analysis(
            {"snippet": "app.get('/x', handler);"})
        self.assertEqual(guessed_js["signals"]["language"], "javascript")
        self.assertEqual(guessed_js["delta"], 2.0)
        guessed_py = hypothesis.structure_analysis(
            {"source": "def f():\n    db.delete(1)\n"})
        self.assertEqual(guessed_py["signals"]["language"], "python")
        self.assertEqual(guessed_py["delta"], 4.0)

        many_bad = "\n".join(
            f"def f{i}():\n    db.save({i})\n" for i in range(4))
        bounded = hypothesis.structure_analysis(
            {"language": "python", "code": many_bad})
        self.assertEqual(bounded["delta"], 10.0)
        self.assertIn("bounded to +10", bounded["reasons"][-1])

        many_good = "\n".join(
            f"def g{i}(r):\n    check_owner(r)\n    db.save(r)\n"
            for i in range(3))
        floored = hypothesis.structure_analysis(
            {"language": "python", "code": many_good})
        self.assertEqual(floored["delta"], -6.0)
        self.assertIn("bounded to -6", floored["reasons"][-1])


class HypothesisBuildAndCliTests(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(hypothesis, "dupe_predict", None)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_build_defaults_skips_and_tie_order(self):
        surface = [
            "not-a-dict",
            {"signals": ["invoice"], "dupe_risk": 9},
            {"id": "A", "title": "invoice two", "address": "0xabc",
             "kind": "endpoint", "signals": ["invoice"],
             "dupe_risk": 9},
            {"id": "B", "url": "https://example.test/invoice",
             "signals": ["invoice"], "dupe_risk": 9},
        ]
        ranked = hypothesis.build_hypotheses(surface)
        self.assertEqual(len(ranked), 3)
        self.assertEqual([h["rank"] for h in ranked], [1, 2, 3])
        by_id = {h["surface_id"]: h for h in ranked}
        self.assertEqual(by_id["S2"]["surface"], "surface-2")
        self.assertEqual(by_id["A"]["target"], "0xabc")
        self.assertEqual(by_id["B"]["surface"],
                         "https://example.test/invoice")
        for hyp in ranked:
            self.assertEqual(hyp["dupe_action"],
                             "run dupe-check before deep work")
        # identical scores tie-break on hypothesis id ascending
        same = hypothesis.build_hypotheses([
            {"id": "Z", "name": "invoice", "dupe_risk": 5},
            {"id": "A", "name": "invoice", "dupe_risk": 5}])
        self.assertEqual([h["id"] for h in same],
                         ["A:broken-access-control",
                          "Z:broken-access-control"])
        self.assertEqual(hypothesis.build_hypotheses([]), [])
        self.assertEqual(
            hypothesis.build_hypotheses([{"name": "plain"}]), [])

    def test_load_surface_shapes_and_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)

            def write(name, payload):
                path = work / name
                path.write_text(payload if isinstance(payload, str)
                                else json.dumps(payload),
                                encoding="utf-8")
                return path

            self.assertEqual(
                hypothesis.load_surface(write("a.json", [{"id": 1}])),
                [{"id": 1}])
            merged = hypothesis.load_surface(write("b.json", {
                "assets": [{"id": "a"}], "facts": [{"id": "f"}],
                "endpoints": [{"id": "e"}], "contracts": [{"id": "c"}],
                "ignored": [{"id": "x"}]}))
            self.assertEqual([i["id"] for i in merged],
                             ["a", "f", "e", "c"])
            single = {"name": "invoice", "assets": "not-a-list"}
            self.assertEqual(
                hypothesis.load_surface(write("c.json", single)), [single])
            with self.assertRaises(ValueError):
                hypothesis.load_surface(write("d.json", "42"))
            with self.assertRaises(ValueError):
                hypothesis.load_surface(write("e.json", "{broken"))
            with self.assertRaises(OSError):
                hypothesis.load_surface(work / "missing.json")

    def test_render_md_empty_and_full(self):
        empty = hypothesis.render_md([], "surface.json")
        self.assertIn("No rule matched", empty)
        ranked = hypothesis.build_hypotheses([{
            "id": "S1", "name": "vault withdraw",
            "signals": ["withdraw", "vault"], "dupe_risk": 2,
            "language": "python",
            "code": "def withdraw(a):\n    db.save(a)\n"}])
        md = hypothesis.render_md(ranked, "surface.json")
        self.assertIn("| Rank | Score | Band | Class | Surface |", md)
        self.assertIn("Target: `unspecified`", md)
        self.assertIn("Structure +4:", md)
        self.assertIn("Dupe risk 2.0/10 (explicit dupe_risk)", md)
        self.assertIn("Routing: skills", md)
        self.assertTrue(md.endswith("\n"))

    def _surface_file(self, work):
        surface = [
            {"id": "S1", "name": "invoice API", "signals": ["invoice"],
             "auth": "none", "value_at_risk": 1_000_000, "dupe_risk": 1},
            {"id": "S2", "name": "comment field",
             "signals": ["comment"], "auth": "admin",
             "value_at_risk": 10, "dupe_risk": 9},
        ]
        path = work / "surface.json"
        path.write_text(json.dumps(surface), encoding="utf-8")
        return path

    def test_main_rank_json_stdout_top_and_min_score(self):
        with tempfile.TemporaryDirectory() as tmp:
            surface = self._surface_file(Path(tmp))
            rc, out, err = capture(
                hypothesis.main, ["rank", str(surface), "--json"])
            self.assertEqual((rc, err), (0, ""))
            data = json.loads(out)
            self.assertEqual(data["source"], str(surface))
            self.assertGreaterEqual(data["count"], 2)
            self.assertEqual(data["hypotheses"][0]["rank"], 1)

            rc, out, _ = capture(hypothesis.main,
                                 ["rank", str(surface), "--top", "1"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["count"], 1)

            top_score = data["hypotheses"][0]["score"]
            rc, out, _ = capture(
                hypothesis.main,
                ["rank", str(surface), "--min-score", str(top_score)])
            kept = json.loads(out)["hypotheses"]
            self.assertTrue(kept)
            self.assertTrue(all(h["score"] >= top_score for h in kept))
            self.assertEqual([h["rank"] for h in kept],
                             list(range(1, len(kept) + 1)))

    def test_main_rank_md_out_file_and_bad_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            surface = self._surface_file(work)
            out_path = work / "HYPOTHESES.md"
            rc, out, err = capture(
                hypothesis.main,
                ["rank", str(surface), "--format", "md",
                 "--out", str(out_path)])
            self.assertEqual(rc, 0, err)
            self.assertIn(f"hypotheses -> {out_path}", out)
            md = out_path.read_text(encoding="utf-8")
            self.assertIn("# Ranked hypotheses", md)
            self.assertIn("invoice API", md)

            rc, out, err = capture(
                hypothesis.main, ["rank", str(work / "missing.json")])
            self.assertEqual(rc, 2)
            self.assertEqual(out, "")
            self.assertIn("error:", err)

            bad = work / "bad.json"
            bad.write_text("{nope", encoding="utf-8")
            rc, _, err = capture(hypothesis.main, ["rank", str(bad)])
            self.assertEqual(rc, 2)
            self.assertIn("error:", err)

    def test_main_rank_outcome_ledger(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            surface = self._surface_file(work)
            ledger = work / "ledger.jsonl"
            ledger.write_text("\n".join(json.dumps(
                {"class": "broken-access-control",
                 "verdict": "duplicate"}) for _ in range(6)) + "\n",
                encoding="utf-8")
            rc, out, err = capture(
                hypothesis.main,
                ["rank", str(surface), "--outcome-ledger", str(ledger)])
            self.assertEqual(rc, 0, err)
            hyps = json.loads(out)["hypotheses"]
            idor = next(h for h in hyps
                        if h["class"] == "broken-access-control")
            self.assertLess(idor["outcome_multiplier"], 1.0)
            self.assertLess(idor["score"], idor["score_before_outcomes"])
            self.assertIn("6 duplicate", idor["outcome_evidence"])

            with mock.patch.object(hypothesis, "outcome_ledger", None):
                rc, _, err = capture(
                    hypothesis.main,
                    ["rank", str(surface),
                     "--outcome-ledger", str(ledger)])
            self.assertEqual(rc, 2)
            self.assertIn("outcome_ledger module unavailable", err)

    def test_main_self_test(self):
        rc, out, err = capture(hypothesis.main, ["self-test"])
        self.assertEqual(rc, 0, err)
        self.assertIn("self-test: 6/6 PASS", out)
        self.assertIn("python unguarded write raises score", out)


# ----------------------------------------------------------- peer_review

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
                                  "already returns the full victim record",
        "platform": "hackerone",
        "fee_status": "free",
    }


class PeerReviewUnitTests(unittest.TestCase):
    def setUp(self):
        self.scope = Scope.from_text("*.example.test\n")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.good = strong_finding(self.work)

    def review(self, finding):
        return peer_review.review_finding(finding, self.scope, self.work)

    def test_evidence_paths_and_gate_normalization(self):
        digest = "AB" * 32
        finding = {
            "evidence": [
                {"path": " a.txt ", "sha256": digest},
                {"path": "", "sha256": "x"},
                {"sha256": "y"},
                " b.txt ",
                "",
                7,
            ],
            "evidence_hashes": {"c.txt": "CD" * 32},
            "negative_control": {"action": "try own", "expected": "200",
                                 "observed": "200 own only",
                                 "inert": True},
        }
        paths, hashes = peer_review._evidence_paths(finding)
        self.assertEqual(paths, ["a.txt", "b.txt", "7"])
        self.assertEqual(hashes, {"a.txt": digest.lower(),
                                  "c.txt": "cd" * 32})
        normalized = peer_review._gate_finding(finding)
        self.assertEqual(normalized["evidence"], paths)
        self.assertEqual(normalized["negative_control"],
                         "try own 200 200 own only")
        # original finding untouched
        self.assertIsInstance(finding["negative_control"], dict)
        prose = peer_review._gate_finding({"negative_control": "kept"})
        self.assertEqual(prose["negative_control"], "kept")
        self.assertEqual(peer_review._evidence_paths({}), ([], {}))

    def test_parse_impact_quantification(self):
        self.assertEqual(peer_review.parse_impact_quantification({}),
                         (None, [], False))
        for raw in ({}, [], "lots"):
            parsed, problems, present = \
                peer_review.parse_impact_quantification(
                    {"impact_quantification": raw})
            self.assertIsNone(parsed)
            self.assertTrue(present)
            self.assertIn("empty", problems[0])
        parsed, problems, present = peer_review.parse_impact_quantification(
            {"impact_quantification": {"unrelated": 1}})
        self.assertIsNone(parsed)
        self.assertIn("carries none of", problems[0])
        parsed, problems, _ = peer_review.parse_impact_quantification(
            {"impact_quantification": {
                "funds_at_risk": True, "users_affected": 1.5,
                "privilege_gained": "god", "persistence": "forever"}})
        self.assertIsNone(parsed)
        self.assertEqual(len(problems), 4)
        parsed, problems, _ = peer_review.parse_impact_quantification(
            {"impact_quantification": {
                "funds_at_risk": 12, "users_affected": 3,
                "privilege_gained": " Admin ", "persistence": True}})
        self.assertEqual(problems, [])
        self.assertEqual(parsed, {"funds_at_risk": 12.0,
                                  "users_affected": 3,
                                  "privilege_gained": "admin",
                                  "persistence": "persistent"})
        parsed, _, _ = peer_review.parse_impact_quantification(
            {"impact_quantification": {"persistence": False}})
        self.assertEqual(parsed, {"persistence": "none"})
        parsed, problems, _ = peer_review.parse_impact_quantification(
            {"impact_quantification": {"funds_at_risk": -1,
                                       "users_affected": -2}})
        self.assertEqual(len(problems), 2)

    def test_quantified_strength_and_suggested_severity(self):
        self.assertEqual(peer_review.quantified_strength(None), 0)
        self.assertEqual(peer_review.quantified_strength({}), 0)
        self.assertEqual(peer_review.quantified_strength(
            {"users_affected": 1, "privilege_gained": "own-account"}), 0)
        self.assertEqual(peer_review.quantified_strength(
            {"users_affected": 2}), 1)
        self.assertEqual(peer_review.quantified_strength(
            {"privilege_gained": "user"}), 1)
        self.assertEqual(peer_review.quantified_strength(
            {"funds_at_risk": 0.01}), 2)
        self.assertEqual(peer_review.quantified_strength(
            {"users_affected": 101}), 2)
        self.assertEqual(peer_review.quantified_strength(
            {"privilege_gained": "admin"}), 2)

        strong_q = {"impact_quantification": {"funds_at_risk": 100}}
        self.assertIn("high-or-critical",
                      peer_review.suggested_severity(strong_q))
        limited_q = {"impact_quantification": {"users_affected": 5}}
        self.assertIn("medium at most",
                      peer_review.suggested_severity(limited_q))
        zero_q = {"impact_quantification": {"users_affected": 1}}
        self.assertIn("low or informational",
                      peer_review.suggested_severity(zero_q))
        self.assertIn("high-or-critical", peer_review.suggested_severity(
            {"impact": "funds drained from victim"}))
        self.assertIn("medium at most", peer_review.suggested_severity(
            {"impact": "own account metadata shown"}))
        self.assertIn("low or informational",
                      peer_review.suggested_severity({"impact": "a banner"}))
        # broken quantification falls back to prose
        broken = {"impact_quantification": {"funds_at_risk": "lots"},
                  "impact": "admin access gained"}
        self.assertIn("high-or-critical",
                      peer_review.suggested_severity(broken))

    def test_calibration_matrix_all_tiers(self):
        self.assertEqual(peer_review.calibration_checks({}, "high"),
                         ([], None))
        for impact, likelihood, tier in (
                ("high", "high", "high"), ("high", "medium", "high"),
                ("high", "low", "medium"), ("medium", "high", "high"),
                ("medium", "medium", "medium"), ("medium", "low", "low"),
                ("low", "high", "medium"), ("low", "medium", "low"),
                ("low", "low", "informational")):
            with self.subTest(impact=impact, likelihood=likelihood):
                checks, got = peer_review.calibration_checks(
                    {"impact_level": impact,
                     "likelihood_level": likelihood}, tier)
                self.assertEqual(got, tier)
                self.assertEqual(checks[0]["verdict"], "pass")
        checks, tier = peer_review.calibration_checks(
            {"impact_level": "low", "likelihood_level": "low"}, "critical")
        self.assertEqual(tier, "informational")
        # Advisory only: the matrix never caps claimed severity.
        self.assertEqual(checks[0]["verdict"], "warn")
        self.assertIn("preserved", checks[0]["detail"])
        for finding in ({"impact_level": "high"},
                        {"likelihood_level": "low"},
                        {"impact_level": "huge",
                         "likelihood_level": "low"}):
            checks, tier = peer_review.calibration_checks(finding, "low")
            self.assertIsNone(tier)
            self.assertEqual(checks[0]["verdict"], "fail")


class PeerReviewFindingTests(unittest.TestCase):
    def setUp(self):
        self.scope = Scope.from_text("*.example.test\n")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.good = strong_finding(self.work)

    def review(self, finding):
        return peer_review.review_finding(finding, self.scope, self.work)

    def variant(self, **changes):
        return self.review({**self.good, **changes})

    def test_non_dict_and_empty_finding(self):
        result = self.review("not a finding")
        self.assertEqual(result["verdict"], "REJECT")
        self.assertEqual(result["title"], "<invalid>")
        self.assertEqual(result["checks"][0]["check"], "shape")
        result = self.review({})
        checks = check_map(result)
        self.assertEqual(result["title"], "<untitled>")
        self.assertEqual(checks["scope"]["detail"], "no target recorded")
        self.assertEqual(checks["negative-control"]["verdict"], "fail")
        self.assertIn("no negative control",
                      checks["negative-control"]["detail"])
        self.assertEqual(checks["impact"]["detail"], "no impact recorded")
        self.assertEqual(checks["dupe"]["detail"],
                         "dupe check not recorded")
        # absent quantification below high is noted, not failed
        self.assertEqual(checks["impact-quantification"]["verdict"], "pass")
        self.assertEqual(checks["severity"]["detail"],
                         "severity deferred to triage")
        self.assertNotIn("platform-fee", checks)
        self.assertNotIn("severity-basis", checks)

    def test_strong_passes_and_review_findings_batch(self):
        result = self.review(self.good)
        self.assertEqual(result["verdict"], "PASS", result["checks"])
        self.assertIsNone(result["matrix_tier"])
        batch = peer_review.review_findings(
            [self.good, {**self.good, "dupe_risk": 9}],
            self.scope, self.work)
        self.assertEqual([r["verdict"] for r in batch],
                         ["PASS", "REJECT"])

    def test_reproduction_variants(self):
        # independent text, no author recorded: still a second run
        result = self.variant(author="", reproduced_by="",
                              independent_reproduction="reran on fork")
        self.assertEqual(
            check_map(result)["independent-reproduction"]["verdict"],
            "pass")
        result = self.variant(reproduction_result="")
        self.assertEqual(
            check_map(result)["independent-reproduction"]["detail"],
            "second run recorded")
        result = self.variant(reproduced_by="HUNTER-A")
        check = check_map(result)["independent-reproduction"]
        self.assertEqual(check["verdict"], "fail")
        self.assertIn("rerun", check["detail"])
        result = self.variant(independent_reproduction=None)
        self.assertIn("no independent reproduction",
                      check_map(result)["independent-reproduction"]
                      ["detail"])

    def test_reproduction_record_branches(self):
        for record, needle in (
                (None, "required for high/critical"),
                ({"exit_code": 0, "output_sha256": "a" * 64},
                 "command missing"),
                ({"command": "poc", "exit_code": 2,
                 "output_sha256": "a" * 64}, "exit_code must be 0"),
                ({"command": "poc", "exit_code": 0,
                 "output_sha256": "short"}, "64-hex")):
            with self.subTest(record=record):
                result = self.variant(reproduction_record=record)
                check = check_map(result)["reproduction-record"]
                self.assertEqual(check["verdict"], "fail")
                self.assertIn(needle, check["detail"])
        # below high, a present record is noted; absent adds no check
        medium = {**self.good, "severity": "medium"}
        result = self.review(medium)
        self.assertEqual(check_map(result)["reproduction-record"]
                         ["verdict"], "pass")
        del medium["reproduction_record"]
        self.assertNotIn("reproduction-record",
                         check_map(self.review(medium)))

    def test_negative_control_branches(self):
        for control in ({"action": "try", "observed": "403"},
                        {"observed": "403", "inert": True},
                        {"action": "try", "inert": True},
                        {"action": "try", "observed": "200",
                         "inert": False}):
            with self.subTest(control=control):
                result = self.variant(negative_control=control)
                self.assertEqual(check_map(result)["negative-control"]
                                 ["verdict"], "fail")
        # prose control is fine below high when concrete and inert
        medium = {**self.good, "severity": "medium",
                  "negative_control": "own invoice list only shows "
                                      "attacker rows; logged-out 401"}
        result = self.review(medium)
        self.assertEqual(check_map(result)["negative-control"]["detail"],
                         "concrete control, stayed inert")
        medium["negative_control"] = "tried some things, looked fine ok"
        result = self.review(medium)
        self.assertIn("vague", check_map(result)["negative-control"]
                      ["detail"])
        medium["negative_control"] = ""
        result = self.review(medium)
        self.assertIn("no negative control",
                      check_map(result)["negative-control"]["detail"])

    def test_impact_and_quantification_branches(self):
        result = self.variant(
            impact="could lead to exposure; victim record returned",
            severity="medium")
        self.assertEqual(check_map(result)["impact"]["verdict"], "pass")
        result = self.variant(impact="potentially serious, in theory",
                              severity="medium")
        check = check_map(result)["impact"]
        self.assertEqual(check["verdict"], "fail")
        self.assertIn("speculative", check["detail"])

        no_q = {k: v for k, v in self.good.items()
                if k != "impact_quantification"}
        result = self.review(no_q)
        self.assertIn("no structured impact_quantification",
                      check_map(result)["impact-quantification"]["detail"])
        result = self.variant(impact_quantification={"funds_at_risk": "x"})
        self.assertIn("funds_at_risk must be",
                      check_map(result)["impact-quantification"]["detail"])
        result = self.variant(severity="critical")
        # users 5000 > 1000 carries critical scale
        self.assertEqual(check_map(result)["impact-quantification"]
                         ["verdict"], "pass")
        result = self.variant(
            severity="critical",
            impact_quantification={"funds_at_risk": 0,
                                   "users_affected": 500,
                                   "privilege_gained": "user",
                                   "persistence": "session"})
        self.assertIn("no critical-scale",
                      check_map(result)["impact-quantification"]["detail"])
        result = self.variant(
            impact_quantification={"funds_at_risk": 0,
                                   "users_affected": 1,
                                   "privilege_gained": "own-account",
                                   "persistence": "none"})
        self.assertIn("evidence gap, not a downgrade",
                      check_map(result)["impact-quantification"]["detail"])

    def test_severity_branches(self):
        # quantified strength carries high even with plain prose
        result = self.variant(impact="record body shown in response")
        self.assertEqual(check_map(result)["severity"]["verdict"], "pass")
        # own-account prose contradicts the numbers
        result = self.variant(
            impact="own account email address shown back")
        check = check_map(result)["severity"]
        self.assertEqual(check["verdict"], "fail")
        self.assertIn("claimed high preserved", check["detail"])
        # strong impact but no basis: severity and basis both fail
        result = self.variant(severity_basis="")
        checks = check_map(result)
        self.assertEqual(checks["severity"]["verdict"], "fail")
        self.assertEqual(checks["severity-basis"]["verdict"], "fail")
        for severity in ("medium", "low", "informational"):
            result = self.variant(severity=severity)
            self.assertIn("no overclaim detected",
                          check_map(result)["severity"]["detail"])
        result = self.variant(severity="defer to triage")
        self.assertEqual(check_map(result)["severity"]["detail"],
                         "severity deferred to triage")
        # matrix tier is advisory metadata; claimed severity wins
        result = self.variant(impact_level="high",
                              likelihood_level="high")
        self.assertEqual(result["matrix_tier"], "high")
        self.assertEqual(result["severity"], "high")
        self.assertTrue(result["severity_preserved"])
        self.assertIn("high (claimed, preserved",
                      result["suggested_severity"])

    def test_dupe_branches(self):
        self.assertEqual(check_map(self.variant(dupe_risk=8))["dupe"]
                         ["verdict"], "fail")
        self.assertEqual(check_map(self.variant(dupe_risk=True))["dupe"]
                         ["verdict"], "pass")  # bool is not a risk score
        no_check = {k: v for k, v in self.good.items() if k != "dupe_check"}
        self.assertIn("structured dupe_check",
                      check_map(self.review(no_check))["dupe"]["detail"])
        malformed = [
            ({"top_score": "high", "band": "weak-overlap",
              "neighbours": [{"id": "x"}]}, "top_score must be"),
            ({"top_score": True, "band": "weak-overlap",
              "neighbours": [{"id": "x"}]}, "top_score must be"),
            ({"top_score": 1.5, "band": "weak-overlap",
              "neighbours": [{"id": "x"}]}, "top_score must be"),
            ({"top_score": 0.2, "band": "same-ish",
              "neighbours": [{"id": "x"}]}, "band must come from"),
            ({"top_score": 0.2, "band": "weak-overlap",
              "neighbours": []}, "neighbours must list"),
            ({"top_score": 0.2, "band": "weak-overlap",
              "neighbours": "x"}, "neighbours must list"),
            ({"top_score": 0.6, "band": "possible-dupe",
              "neighbours": [{"id": "x"}],
              "differentiated_root_cause": "short"},
             "root-cause difference"),
        ]
        for dupe_check, needle in malformed:
            with self.subTest(needle=needle):
                result = self.variant(dupe_check=dupe_check)
                check = check_map(result)["dupe"]
                self.assertEqual(check["verdict"], "fail")
                self.assertIn(needle, check["detail"])
        # below high, prose dupe record passes without structured check
        medium = {**no_check, "severity": "medium"}
        self.assertEqual(check_map(self.review(medium))["dupe"]["detail"],
                         "dupe check recorded")

    def test_chain_evidence_and_fee_branches(self):
        chained = self.variant(
            title="Open redirect alone on login",
            chained_impact="redirect carries OAuth code to attacker")
        check = check_map(chained)["chain"]
        self.assertEqual(check["verdict"], "pass")
        self.assertIn("chained to:", check["detail"])

        no_hashes = {k: v for k, v in self.good.items()
                     if k != "evidence_hashes"}
        result = self.review(no_hashes)
        self.assertEqual(check_map(result)["evidence-integrity"]
                         ["verdict"], "warn")
        self.assertEqual(result["verdict"], "PASS")

        digest = hashlib.sha256(
            (self.work / "evidence.txt").read_bytes()).hexdigest()
        dict_evidence = {**no_hashes,
                         "evidence": [{"path": "evidence.txt",
                                       "sha256": digest.upper()}]}
        result = self.review(dict_evidence)
        self.assertEqual(check_map(result)["evidence-integrity"]
                         ["detail"], "1 evidence hash(es) match")

        absolute = {**no_hashes, "evidence_hashes": {
            str(self.work / "evidence.txt"): digest}}
        self.assertEqual(check_map(self.review(absolute))
                         ["evidence-integrity"]["verdict"], "pass")

        for hashes, needle in (
                ({"evidence.txt": "xyz"}, "not 64 hex"),
                ({"ghost.txt": "a" * 64}, "file missing"),
                ({"evidence.txt": "0" * 64}, "sha256 mismatch")):
            with self.subTest(needle=needle):
                result = self.variant(evidence_hashes=hashes)
                check = check_map(result)["evidence-integrity"]
                self.assertEqual(check["verdict"], "fail")
                self.assertIn(needle, check["detail"])

        decided = self.variant(fee_status="fee",
                               fee_decision="owner approved 2026-12-28")
        self.assertEqual(check_map(decided)["platform-fee"]["verdict"],
                         "pass")
        platform_only = self.variant(fee_status="")
        self.assertIn("on hackerone",
                      check_map(platform_only)["platform-fee"]["detail"])
        neither = {k: v for k, v in self.good.items()
                   if k not in ("platform", "fee_status")}
        self.assertNotIn("platform-fee", check_map(self.review(neither)))

    def test_basis_and_mitigations_only_for_high(self):
        medium = {**self.good, "severity": "medium",
                  "severity_basis": "", "mitigations_considered": ""}
        checks = check_map(self.review(medium))
        self.assertNotIn("severity-basis", checks)
        self.assertNotIn("mitigations", checks)
        result = self.variant(mitigations_considered="rate limit")
        self.assertEqual(check_map(result)["mitigations"]["verdict"],
                         "fail")


class PeerReviewCliTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.good = strong_finding(self.work)
        (self.work / "scope.txt").write_text("*.example.test\n",
                                             encoding="utf-8")

    def write_findings(self, findings):
        path = self.work / "findings.json"
        path.write_text(json.dumps({"findings": findings}),
                        encoding="utf-8")
        return path

    def test_main_check_json_and_text(self):
        findings = self.write_findings([self.good])
        rc, out, err = capture(
            peer_review.main,
            ["peer_review.py", "check", str(findings),
             "--scope", str(self.work / "scope.txt"), "--json"])
        self.assertEqual((rc, err), (0, ""))
        data = json.loads(out)
        self.assertEqual((data["passed"], data["rejected"]), (1, 0))
        self.assertEqual(data["results"][0]["verdict"], "PASS")

        weak = {**self.good, "dupe_risk": "high",
                "independent_reproduction": False}
        self.write_findings([self.good, weak])
        rc, out, _ = capture(
            peer_review.main,
            ["peer_review.py", "check", str(findings),
             "--scope", str(self.work / "scope.txt")])
        self.assertEqual(rc, 1)
        self.assertIn("[PASS] Cross-account invoice read", out)
        self.assertIn("[REJECT] Cross-account invoice read", out)
        self.assertIn("FAIL dupe:", out)
        self.assertIn("FAIL independent-reproduction:", out)
        self.assertIn("peer review: 1/2 pass", out)

    def test_main_check_input_errors(self):
        findings = self.write_findings([self.good])
        # no findings argument at all
        rc, _, err = capture(peer_review.cmd_check, ["check"])
        self.assertEqual(rc, 2)
        self.assertIn("Adversarial peer review", err)
        # scope flag missing, and scope flag with no value
        for argv in (["peer_review.py", "check", str(findings)],
                     ["peer_review.py", "check", str(findings), "--scope"]):
            rc, _, err = capture(peer_review.main, argv)
            self.assertEqual(rc, 2)
            self.assertIn("--scope scope.txt is required", err)
        # missing scope file / missing findings / malformed findings
        rc, _, err = capture(
            peer_review.main,
            ["peer_review.py", "check", str(findings),
             "--scope", str(self.work / "nope.txt")])
        self.assertEqual(rc, 2)
        self.assertIn("error:", err)
        rc, _, err = capture(
            peer_review.main,
            ["peer_review.py", "check", str(self.work / "nope.json"),
             "--scope", str(self.work / "scope.txt")])
        self.assertEqual(rc, 2)
        bad = self.work / "bad.json"
        bad.write_text('{"findings": "not-a-list"}', encoding="utf-8")
        rc, _, err = capture(
            peer_review.main,
            ["peer_review.py", "check", str(bad),
             "--scope", str(self.work / "scope.txt")])
        self.assertEqual(rc, 2)
        self.assertIn("findings must be a list", err)

    def test_main_usage_and_self_test(self):
        for argv in (["peer_review.py"], ["peer_review.py", "bogus"]):
            rc, out, _ = capture(peer_review.main, argv)
            self.assertEqual(rc, 2)
            self.assertIn("Adversarial peer review", out)
        rc, out, err = capture(peer_review.main,
                               ["peer_review.py", "self-test"])
        self.assertEqual(rc, 0, err)
        self.assertIn("21/21 PASS", out)
        self.assertIn("structured self-test: 8/8 PASS", out)
        self.assertIn("calibration self-test: 6/6 PASS", out)


# ---------------------------------------------------------- dupe_predict

DUPE_DOCS = [
    {"id": "known-idor", "title": "idor invoice", "source": "test",
     "text": "idor invoice object id missing authorization "
             "attacker reads victim record"},
    {"id": "known-xss", "title": "stored xss", "source": "test",
     "text": "stored cross site scripting comment moderation "
             "admin renders unescaped html"},
    {"id": "known-vault", "title": "vault shares", "source": "test",
     "text": "vault share inflation donation deposit redeem "
             "exchange rate rounding totalassets"},
]


def write_bitsec_cache(work, rows, joins=True):
    cache = work / "bitsec"
    cache.mkdir(parents=True, exist_ok=True)
    fields = ["finding_uid", "title", "vuln_leaf", "vuln_group",
              "body_text", "firm_id", "severity", "engagement_id",
              "report_id"]
    with gzip.open(cache / "findings.csv.gz", "wt", encoding="utf-8",
                   newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: row.get(k, "") for k in fields})
    if joins:
        (cache / "engagements.csv").write_text(
            "engagement_id,project\ne1,VaultProj\ne2,OtherProj\n",
            encoding="utf-8")
        (cache / "reports.csv").write_text(
            "report_id,url\nr1,https://example.test/report1\n"
            "r2,https://example.test/report2\n", encoding="utf-8")
        (cache / "firms.csv").write_text(
            "firm_id,name\nf1,Firm One\nf2,Firm Two\n", encoding="utf-8")
    return cache


BITSEC_ROWS = [
    {"finding_uid": "u1", "title": "Reentrancy in vault withdraw",
     "vuln_leaf": "reentrancy", "vuln_group": "access",
     "body_text": "external call before balance update drains vault",
     "firm_id": "f1", "severity": "high",
     "engagement_id": "e1", "report_id": "r1"},
    # exact dupe of u1 (same firm/title/leaf): deduped by the prefilter
    {"finding_uid": "u1-copy", "title": "Reentrancy in vault withdraw",
     "vuln_leaf": "reentrancy", "vuln_group": "access",
     "body_text": "duplicate occurrence", "firm_id": "f1",
     "severity": "high", "engagement_id": "e1", "report_id": "r1"},
    {"finding_uid": "u2", "title": "Vault withdraw callback reentry",
     "vuln_leaf": "reentrancy", "vuln_group": "access",
     "body_text": "callback re-enters withdraw, stale accounting",
     "firm_id": "f2", "severity": "critical",
     "engagement_id": "e2", "report_id": "r2"},
    {"finding_uid": "u3", "title": "Oracle spot price manipulation",
     "vuln_leaf": "oracle-manipulation", "vuln_group": "pricing",
     "body_text": "flash loan moves spot price before liquidation",
     "firm_id": "f2", "severity": "high",
     "engagement_id": "e2", "report_id": "r2"},
    {"finding_uid": "u4", "title": "Missing event on pause",
     "vuln_leaf": "code-quality", "vuln_group": "style",
     "body_text": "pause emits no event", "firm_id": "f1",
     "severity": "low", "engagement_id": "e1", "report_id": "r1"},
]


class DupeTextTests(unittest.TestCase):
    def test_stem_and_tokenize(self):
        self.assertEqual(dupe_predict._stem("reading"), "read")
        self.assertEqual(dupe_predict._stem("invoices"), "invoic")
        self.assertEqual(dupe_predict._stem("gas"), "gas")  # too short
        tokens = dupe_predict.tokenize(
            "The victim-invoice, cross_account IDs!")
        self.assertNotIn("the", tokens)
        self.assertIn("victim", tokens)
        self.assertIn("victim-invoice", tokens)
        self.assertIn("cross_account", tokens)
        self.assertEqual(dupe_predict.tokenize(""), [])
        self.assertEqual(dupe_predict.tokenize(None), ["none"])

    def test_concepts_and_trigrams(self):
        found = dupe_predict.concepts_of(
            "IDOR plus JWT forgery and stored XSS in admin panel")
        self.assertIn("broken-access-control", found)
        self.assertIn("auth-bypass", found)
        self.assertIn("xss", found)
        self.assertEqual(dupe_predict.concepts_of("plain words here"), {})
        self.assertEqual(dupe_predict.trigrams("Ab cd!"),
                         ["ab ", "b c", " cd"])
        self.assertEqual(dupe_predict.trigrams("ab"), [])
        self.assertEqual(dupe_predict.trigrams(""), [])

    def test_verdict_band_boundaries(self):
        for score, want in ((1.0, "likely-dupe"), (0.55, "likely-dupe"),
                            (0.549, "possible-dupe"),
                            (0.35, "possible-dupe"),
                            (0.349, "weak-overlap"),
                            (0.18, "weak-overlap"),
                            (0.179, "likely-novel"), (0.0, "likely-novel")):
            with self.subTest(score=score):
                self.assertEqual(dupe_predict.verdict_band(score), want)

    def test_tfidf_and_cosine_helpers(self):
        index = dupe_predict._Tfidf([["alpha", "beta"], ["alpha"]])
        self.assertGreater(index.idf["beta"], index.idf["alpha"])
        self.assertEqual(index.vector(["unknown-term"]), {})
        self.assertEqual(index.vector([]), {})
        repeated = index.vector(["alpha", "alpha", "beta"])
        self.assertAlmostEqual(
            sum(v * v for v in repeated.values()), 1.0, places=6)
        self.assertEqual(dupe_predict._cosine({}, {"a": 1.0}), 0.0)
        self.assertAlmostEqual(
            dupe_predict._cosine({"a": 1.0}, {"a": 1.0, "b": 9.0}), 1.0)
        from collections import Counter
        self.assertEqual(
            dupe_predict._counter_cosine(Counter(), Counter({"a": 1})), 0.0)
        self.assertAlmostEqual(dupe_predict._counter_cosine(
            Counter({"a": 2}), Counter({"a": 1})), 1.0)
        self.assertEqual(dupe_predict._counter_cosine(
            Counter({"a": 1}), Counter({"b": 1})), 0.0)


class DupeCorpusLoadingTests(unittest.TestCase):
    def test_load_index_docs(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "index.json"
            path.write_text(json.dumps([
                {"name": "hunt-idor", "group": "web2-auth",
                 "keywords": ["invoice", "tenant"],
                 "description": "object id read",
                 "path": "skills/hunt-idor"},
                {"name": "bare"},
            ]), encoding="utf-8")
            docs = dupe_predict.load_index_docs(path)
            self.assertEqual(docs[0]["id"], "skills/hunt-idor")
            self.assertEqual(docs[0]["source"], "dupe-index")
            self.assertIn("hunt idor", docs[0]["text"])
            self.assertIn("invoice tenant", docs[0]["text"])
            self.assertEqual(docs[1]["id"], "bare")
            bad = Path(tmp) / "bad.json"
            bad.write_text("{broken", encoding="utf-8")
            with self.assertRaises(ValueError):
                dupe_predict.load_index_docs(bad)
            with self.assertRaises(OSError):
                dupe_predict.load_index_docs(Path(tmp) / "missing.json")

    def test_load_skill_docs(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            self.assertEqual(
                dupe_predict.load_skill_docs(work / "nope"), [])
            (work / "skills" / "alpha").mkdir(parents=True)
            (work / "skills" / "beta").mkdir(parents=True)
            (work / "skills" / "alpha" / "SKILL.md").write_text(
                "alpha body idor", encoding="utf-8")
            (work / "skills" / "beta" / "SKILL.md").write_text(
                "beta body xss", encoding="utf-8")
            (work / "skills" / "beta" / "notes.md").write_text(
                "not a skill", encoding="utf-8")
            with mock.patch.object(dupe_predict, "REPO", work):
                docs = dupe_predict.load_skill_docs(work / "skills")
            self.assertEqual([d["title"] for d in docs], ["alpha", "beta"])
            self.assertEqual(docs[0]["id"], "skills/alpha/SKILL.md")
            self.assertEqual(docs[0]["source"], "skill-full-text")
            self.assertIn("alpha body", docs[0]["text"])

    def test_load_corpus_docs_directory_and_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / "sub").mkdir()
            (work / "a.md").write_text("idor invoice notes",
                                       encoding="utf-8")
            (work / "sub" / "b.txt").write_text("xss comment notes",
                                                encoding="utf-8")
            (work / "c.json").write_text("{}", encoding="utf-8")
            docs = dupe_predict.load_corpus_docs(work)
            self.assertEqual([d["title"] for d in docs], ["a", "b"])
            self.assertTrue(all(d["source"] == "corpus" for d in docs))

            single = dupe_predict.load_corpus_docs(work / "a.md")
            self.assertEqual(len(single), 1)
            self.assertIn("idor invoice", single[0]["text"])
            with self.assertRaises(ValueError):
                dupe_predict.load_corpus_docs(work / "missing.md")

    def test_load_corpus_docs_json_shapes(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)

            def write(name, payload):
                path = work / name
                path.write_text(json.dumps(payload), encoding="utf-8")
                return path

            docs = dupe_predict.load_corpus_docs(write("list.json", [
                {"id": "r1", "title": "IDOR", "impact": "victim read"},
                "not-a-dict",
                {"name": "XSS thing", "description": "stored script"},
                {"text": "orphan body"},
            ]))
            # id falls back to title only, not name
            self.assertEqual([d["id"] for d in docs],
                             ["r1", f"{work / 'list.json'}#3",
                              f"{work / 'list.json'}#4"])
            self.assertIn("victim read", docs[0]["text"])
            self.assertEqual(docs[1]["title"], "XSS thing")

            for key in ("findings", "reports"):
                docs = dupe_predict.load_corpus_docs(write(
                    f"{key}.json", {key: [{"id": "x", "title": "T"}]}))
                self.assertEqual([d["id"] for d in docs], ["x"])
            docs = dupe_predict.load_corpus_docs(write(
                "single.json", {"id": "solo", "title": "Solo"}))
            self.assertEqual([d["id"] for d in docs], ["solo"])


class DupePredictTests(unittest.TestCase):
    def test_predict_ranking_reasons_and_top(self):
        result = dupe_predict.predict(
            "broken object level authorization lets one tenant fetch "
            "another tenant billing record", docs=DUPE_DOCS, top=2)
        self.assertEqual(result["corpus_size"], 3)
        self.assertEqual(len(result["neighbours"]), 2)
        top = result["neighbours"][0]
        self.assertEqual(top["id"], "known-idor")
        self.assertIn("broken-access-control", top["shared_concepts"])
        self.assertIn("root-cause concept", top["reason"])
        self.assertEqual(set(top["components"]),
                         {"word", "concept", "trigram"})
        self.assertEqual(result["top_score"], top["score"])
        self.assertEqual(result["band"],
                         dupe_predict.verdict_band(top["score"]))

        terms_only = dupe_predict.predict(
            "alpha beta", docs=[
                {"id": "b", "title": "", "source": "s",
                 "text": "alpha beta"},
                {"id": "a", "title": "", "source": "s",
                 "text": "alpha beta", "meta": {"firm": "F"}}])
        # equal scores tie-break on id; meta passes through
        self.assertEqual([n["id"] for n in terms_only["neighbours"]],
                         ["a", "b"])
        self.assertEqual(
            set(terms_only["neighbours"][0]["shared_terms"]),
            {"alpha", "beta"})
        self.assertTrue(terms_only["neighbours"][0]["reason"]
                        .startswith("shared terms: "))
        self.assertEqual(terms_only["neighbours"][0]["meta"],
                         {"firm": "F"})

        weak = dupe_predict.predict("zzqx wobblefratz", docs=DUPE_DOCS)
        self.assertEqual(weak["band"], "likely-novel")
        self.assertEqual(weak["neighbours"][0]["reason"],
                         "weak surface overlap only")

    def test_predict_empty_and_prebuilt_index(self):
        empty = dupe_predict.predict("anything", docs=[])
        self.assertEqual(empty, {"query": "anything", "corpus_size": 0,
                                 "top_score": 0.0, "band": "likely-novel",
                                 "neighbours": []})
        index = dupe_predict.SemanticIndex(DUPE_DOCS)
        self.assertIs(dupe_predict.TfidfIndex, dupe_predict.SemanticIndex)
        result = dupe_predict.predict("stored xss admin moderation",
                                      index=index, top=1)
        self.assertEqual(result["neighbours"][0]["id"], "known-xss")
        self.assertEqual(len(result["neighbours"]), 1)

    def test_default_docs_and_index_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            index_path = Path(tmp) / "index.json"
            index_path.write_text(json.dumps(
                [{"name": "only", "description": "idor invoice"}]),
                encoding="utf-8")
            docs = dupe_predict.default_docs(full_text=False,
                                             index_path=index_path)
            self.assertEqual([d["id"] for d in docs], ["only"])

        saved = dupe_predict._DEFAULT_INDEX
        calls = []

        def fake_docs(full_text=True):
            calls.append(full_text)
            return DUPE_DOCS

        try:
            dupe_predict._DEFAULT_INDEX = None
            with mock.patch.object(dupe_predict, "default_docs",
                                   fake_docs):
                first = dupe_predict.default_index(full_text=True)
                second = dupe_predict.default_index(full_text=True)
                self.assertIs(first, second)
                self.assertEqual(calls, [True])
                third = dupe_predict.default_index(full_text=False)
                self.assertIsNot(first, third)
                self.assertEqual(calls, [True, False])
                self.assertEqual(len(third.docs), 3)
        finally:
            dupe_predict._DEFAULT_INDEX = saved

    def test_evaluate_custom_pairs_and_thresholds(self):
        pairs = [("idor invoice victim record",
                  "idor invoice victim record", True),
                 ("stored xss admin comment",
                  "quantum lattice ceremony", False),
                 ("vault share inflation rounding",
                  "unrelated words entirely here", True),
                 ("oracle spot price liquidation",
                  "oracle spot price liquidation", False)]
        result = dupe_predict.evaluate(pairs, threshold=0.35)
        self.assertEqual(result["pairs"], 4)
        self.assertEqual((result["tp"], result["tn"]), (1, 1))
        self.assertEqual((result["fp"], result["fn"]), (1, 1))
        self.assertEqual(result["precision"], 0.5)
        self.assertEqual(result["recall"], 0.5)
        self.assertEqual(len(result["rows"]), 4)
        # impossible threshold: nothing predicted, precision defined as 0
        strict = dupe_predict.evaluate(pairs, threshold=2.0)
        self.assertEqual((strict["tp"], strict["fp"]), (0, 0))
        self.assertEqual(strict["precision"], 0.0)
        self.assertEqual(strict["recall"], 0.0)


class DupeBitsecTests(unittest.TestCase):
    def test_rows_missing_cache_and_joins(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            with self.assertRaises(ValueError) as ctx:
                list(dupe_predict._bitsec_rows(work / "empty"))
            self.assertIn("bitsec cache missing", str(ctx.exception))
            projects, urls, firms = dupe_predict._bitsec_joins(
                work / "empty")
            self.assertEqual((projects, urls, firms), ({}, {}, {}))

            cache = write_bitsec_cache(work, BITSEC_ROWS)
            rows = list(dupe_predict._bitsec_rows(cache))
            self.assertEqual(len(rows), len(BITSEC_ROWS))
            projects, urls, firms = dupe_predict._bitsec_joins(cache)
            self.assertEqual(projects["e1"], "VaultProj")
            self.assertEqual(urls["r2"], "https://example.test/report2")
            self.assertEqual(firms["f1"], "Firm One")

    def test_bitsec_doc_defaults(self):
        doc = dupe_predict._bitsec_doc(
            {"finding_uid": "u9", "title": "T", "firm_id": "fx"},
            {}, {}, {})
        self.assertEqual(doc["id"], "u9")
        self.assertEqual(doc["source"], "bitsec-corpus")
        self.assertEqual(doc["meta"]["firm"], "fx")  # falls back to id
        self.assertEqual(doc["meta"]["project"], "")
        self.assertEqual(doc["meta"]["url"], "")

    def test_load_bitsec_docs_prefilter_dedupe_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = write_bitsec_cache(Path(tmp), BITSEC_ROWS)
            docs = dupe_predict.load_bitsec_docs(
                "reentrancy vault withdraw", cache=cache)
            ids = [d["id"] for d in docs]
            self.assertIn("u1", ids)
            self.assertIn("u2", ids)
            self.assertNotIn("u1-copy", ids)   # deduped occurrence
            self.assertNotIn("u4", ids)        # no query overlap
            top = docs[0]
            self.assertEqual(top["meta"]["firm"], "Firm One")
            self.assertEqual(top["meta"]["project"], "VaultProj")
            capped = dupe_predict.load_bitsec_docs(
                "reentrancy vault withdraw", cache=cache, cap=1)
            self.assertEqual(len(capped), 1)
            self.assertEqual(
                dupe_predict.load_bitsec_docs("zzqx wobble", cache=cache),
                [])

    def test_bitsec_predict_and_lofo_eval(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = write_bitsec_cache(Path(tmp), BITSEC_ROWS)
            result = dupe_predict.bitsec_predict(
                "reentrancy vault withdraw callback", cache=cache, top=2)
            self.assertEqual(result["source"], "bitsec-corpus")
            self.assertEqual(result["prefilter_cap"], 2000)
            self.assertGreater(result["corpus_size"], 0)
            self.assertIn(result["neighbours"][0]["id"], ("u1", "u2"))
            self.assertEqual(
                result["neighbours"][0]["meta"]["vuln_leaf"],
                "reentrancy")

            novel = dupe_predict.bitsec_predict("zzqx wobblefratz",
                                                cache=cache)
            self.assertEqual(novel["corpus_size"], 0)
            self.assertEqual(novel["neighbours"], [])
            self.assertEqual(novel["band"], "likely-novel")
            self.assertEqual(novel["source"], "bitsec-corpus")

            lofo = dupe_predict.bitsec_lofo_eval(
                cache=cache, pool_size=50, max_queries=10)
            self.assertEqual(lofo["pool"], len(BITSEC_ROWS))
            self.assertGreater(lofo["queries"], 0)
            self.assertEqual(lofo["firms_in_pool"], 2)
            self.assertGreaterEqual(lofo["recall_at_5"], 0.0)
            self.assertLessEqual(lofo["recall_at_5"], 1.0)
            self.assertEqual(
                lofo["recall_at_5"],
                round(lofo["hits_at_5"] / lofo["queries"], 4))

    def test_bitsec_lofo_empty_pool(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = write_bitsec_cache(Path(tmp), [
                {"finding_uid": "x", "title": "", "vuln_leaf": ""}])
            lofo = dupe_predict.bitsec_lofo_eval(cache=cache)
            self.assertEqual(lofo["pool"], 0)
            self.assertEqual(lofo["queries"], 0)
            self.assertEqual(lofo["recall_at_5"], 0.0)


class DupeCliTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.index = self.work / "index.json"
        self.index.write_text(json.dumps([
            {"name": "hunt-idor", "group": "web2",
             "keywords": ["invoice", "tenant"],
             "description": "idor invoice object id missing "
                            "authorization victim record"},
            {"name": "hunt-xss", "group": "web2",
             "keywords": ["comment"],
             "description": "stored cross site scripting admin "
                            "moderation unescaped html"},
        ]), encoding="utf-8")
        self.base = ["--index", str(self.index), "--no-full-text"]

    def test_main_query_text_and_json(self):
        rc, out, err = capture(
            dupe_predict.main,
            [*self.base, "idor", "invoice", "victim", "record"])
        self.assertEqual((rc, err), (0, ""))
        self.assertIn("band:", out)
        self.assertIn("corpus 2", out)
        self.assertIn("hunt-idor", out)
        self.assertIn("[hunt-idor]", out)

        rc, out, _ = capture(
            dupe_predict.main,
            [*self.base, "--top", "1", "--json",
             "stored xss admin moderation"])
        self.assertEqual(rc, 0)
        data = json.loads(out)
        self.assertEqual(data["neighbours"][0]["id"], "hunt-xss")
        self.assertEqual(len(data["neighbours"]), 1)
        self.assertEqual(data["corpus_size"], 2)

    def test_main_query_file_and_corpus(self):
        query = self.work / "draft.md"
        query.write_text("vault share inflation donation rounding",
                         encoding="utf-8")
        corpus = self.work / "reports.json"
        corpus.write_text(json.dumps([{
            "id": "known-vault", "title": "vault shares",
            "text": "vault share inflation donation exchange rate "
                    "rounding totalassets"}]), encoding="utf-8")
        rc, out, err = capture(
            dupe_predict.main,
            [*self.base, "--query-file", str(query),
             "--corpus", str(corpus), "--json"])
        self.assertEqual(rc, 0, err)
        data = json.loads(out)
        self.assertEqual(data["corpus_size"], 3)
        self.assertEqual(data["neighbours"][0]["id"], "known-vault")

    def test_main_full_text_extends_corpus(self):
        skill_doc = {"id": "skills/vault/SKILL.md", "title": "vault",
                     "source": "skill-full-text",
                     "text": "vault share inflation donation rounding "
                             "exchange rate totalassets"}
        with mock.patch.object(dupe_predict, "load_skill_docs",
                               return_value=[skill_doc]):
            rc, out, err = capture(
                dupe_predict.main,
                ["--index", str(self.index), "--json",
                 "vault share inflation donation"])
        self.assertEqual((rc, err), (0, ""))
        data = json.loads(out)
        self.assertEqual(data["corpus_size"], 3)  # 2 index + 1 skill
        self.assertEqual(data["neighbours"][0]["id"],
                         "skills/vault/SKILL.md")

    def test_main_input_errors(self):
        rc, _, err = capture(dupe_predict.main, self.base)
        self.assertEqual(rc, 2)
        self.assertIn("empty query", err)
        rc, _, err = capture(
            dupe_predict.main,
            [*self.base, "--query-file", str(self.work / "nope.md")])
        self.assertEqual(rc, 2)
        self.assertIn("error:", err)
        rc, _, err = capture(
            dupe_predict.main,
            ["--index", str(self.work / "nope.json"),
             "--no-full-text", "idor"])
        self.assertEqual(rc, 2)
        bad = self.work / "bad.json"
        bad.write_text("{broken", encoding="utf-8")
        rc, _, err = capture(
            dupe_predict.main,
            ["--index", str(bad), "--no-full-text", "idor"])
        self.assertEqual(rc, 2)
        rc, _, err = capture(
            dupe_predict.main,
            [*self.base, "--corpus", str(self.work / "nope-dir"),
             "idor invoice"])
        self.assertEqual(rc, 2)
        self.assertIn("corpus path not found", err)

    def test_main_eval_and_self_test(self):
        rc, out, err = capture(dupe_predict.main, ["eval"])
        self.assertEqual((rc, err), (0, ""))
        self.assertIn("labeled pairs: 20", out)
        self.assertIn("precision", out)
        # point the default index away so self-test stays on its
        # built-in docs instead of indexing the whole repo
        with mock.patch.object(dupe_predict, "DEFAULT_INDEX",
                               self.work / "absent.json"):
            rc, out, err = capture(dupe_predict.main, ["self-test"])
        self.assertEqual(rc, 0, err)
        self.assertIn("self-test: 5/5 PASS", out)

    def test_main_bitsec_text_json_and_errors(self):
        cache = write_bitsec_cache(self.work, BITSEC_ROWS)
        rc, out, err = capture(
            dupe_predict.main,
            ["--bitsec", "--bitsec-cache", str(cache),
             "reentrancy", "vault", "withdraw"])
        self.assertEqual((rc, err), (0, ""))
        self.assertIn("bitsec band:", out)
        self.assertIn("Firm One", out)
        self.assertIn("reentrancy", out)

        rc, out, _ = capture(
            dupe_predict.main,
            ["--bitsec", "--bitsec-cache", str(cache), "--json",
             "--top", "1", "oracle spot price manipulation"])
        self.assertEqual(rc, 0)
        data = json.loads(out)
        self.assertEqual(data["source"], "bitsec-corpus")
        self.assertEqual(data["neighbours"][0]["id"], "u3")

        rc, _, err = capture(
            dupe_predict.main,
            ["--bitsec", "--bitsec-cache", str(self.work / "empty"),
             "reentrancy"])
        self.assertEqual(rc, 2)
        self.assertIn("bitsec cache missing", err)

    def test_main_bitsec_eval(self):
        cache = write_bitsec_cache(self.work, BITSEC_ROWS)
        rc, out, err = capture(
            dupe_predict.main,
            ["--bitsec-cache", str(cache), "bitsec-eval"])
        self.assertEqual((rc, err), (0, ""))
        self.assertIn("bitsec leave-one-firm-out:", out)
        self.assertIn("recall@5", out)
        rc, _, err = capture(
            dupe_predict.main,
            ["--bitsec-cache", str(self.work / "empty"), "bitsec-eval"])
        self.assertEqual(rc, 2)
        self.assertIn("bitsec cache missing", err)


if __name__ == "__main__":
    unittest.main()
