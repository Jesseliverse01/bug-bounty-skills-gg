"""Core-module coverage tests: vault, blitzstrike filter, repro runner,
foreign benchmark, skill scan baseline, archive probe summary.

These exercise real behaviour on local fixtures only. No network.
"""

import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "machine" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


vault = load("vault")
blitz = load("blitzstrike_filter")
repro = load("repro_runner")
bench = load("foreign_benchmark")
scan = load("skill_scan")
probe = load("archive_fork_probe")


class VaultTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.vault = self.dir / "vault"

    def capture(self, name="note.txt", body="hello token=abc123secret\n"):
        src = self.dir / name
        src.write_text(body, encoding="utf-8")
        return vault.main(["capture", str(src), "--vault", str(self.vault)])

    def test_capture_redacts_and_verify_passes(self):
        self.assertEqual(self.capture(), 0)
        stored = (self.vault / "note.txt").read_text(encoding="utf-8")
        self.assertNotIn("abc123secret", stored)
        self.assertIn("[REDACTED]", stored)
        self.assertEqual(vault.main(["verify", "--vault", str(self.vault)]), 0)
        self.assertEqual(vault.main(["list", "--vault", str(self.vault)]), 0)

    def test_capture_refuses_overwrite_and_missing(self):
        self.assertEqual(self.capture(), 0)
        self.assertEqual(self.capture(), 2)
        missing = self.dir / "nope.txt"
        self.assertEqual(
            vault.main(["capture", str(missing), "--vault", str(self.vault)]), 2)

    def test_verify_detects_tamper_and_extra(self):
        self.assertEqual(self.capture(), 0)
        (self.vault / "note.txt").write_text("tampered", encoding="utf-8")
        self.assertEqual(vault.main(["verify", "--vault", str(self.vault)]), 1)
        self.assertEqual(self.capture("two.txt", "clean\n"), 0)
        (self.vault / "stray.txt").write_text("x", encoding="utf-8")
        self.assertEqual(vault.main(["verify", "--vault", str(self.vault)]), 1)

    def test_binary_and_safe_name(self):
        src = self.dir / "shot.png"
        src.write_bytes(b"\x89PNG\x00\x01")
        self.assertEqual(
            vault.main(["capture", str(src), "--vault", str(self.vault)]), 0)
        self.assertEqual((self.vault / "shot.png").read_bytes(), b"\x89PNG\x00\x01")
        for bad in ("", ".", "..", "a/b", "manifest.json", "sha256sums.txt"):
            with self.assertRaises(ValueError):
                vault.safe_name(bad)
        self.assertEqual(vault.safe_name(" ok.txt "), "ok.txt")

    def test_redact_shapes(self):
        text, changed = vault.redact(
            "Authorization: Bearer abcdefghij\n"
            "Cookie: session=xyz; theme=dark\n"
            "key AKIA1234567890ABCDEF end")
        self.assertTrue(changed)
        self.assertNotIn("abcdefghij", text)
        self.assertNotIn("xyz", text)
        self.assertNotIn("AKIA1234567890ABCDEF", text)
        clean, changed = vault.redact("nothing here")
        self.assertFalse(changed)
        self.assertEqual(clean, "nothing here")

    def test_bad_manifest(self):
        self.vault.mkdir()
        (self.vault / "manifest.json").write_text("{bad", encoding="utf-8")
        with self.assertRaises(ValueError):
            vault.load_manifest(self.vault)
        (self.vault / "manifest.json").write_text("{}", encoding="utf-8")
        with self.assertRaises(ValueError):
            vault.load_manifest(self.vault)


class BlitzFilterTests(unittest.TestCase):
    def test_static_vs_dynamic_require(self):
        self.assertTrue(blitz.is_static_require("const x = require('express');"))
        self.assertTrue(blitz.is_static_require("require('./config');"))
        self.assertFalse(blitz.is_static_require("require(req.query.plugin);"))
        self.assertFalse(blitz.is_static_require("require('./' + name);"))
        self.assertFalse(blitz.is_static_require("const x = 1;"))
        self.assertFalse(blitz.is_static_require(None))

    def test_is_lfi_and_extract(self):
        self.assertTrue(blitz.is_lfi({"type": "Local file inclusion"}))
        self.assertFalse(blitz.is_lfi({"type": "XSS"}))
        self.assertEqual(blitz.extract_findings([{"a": 1}])[0], [{"a": 1}])
        self.assertEqual(
            blitz.extract_findings({"findings": [{"b": 2}]})[0], [{"b": 2}])
        self.assertEqual(blitz.extract_findings({"sinks": [{"c": 3}]})[0], [{"c": 3}])

    def test_scan_js_sqli(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.js").write_text(
                "const q = \"SELECT * FROM users WHERE id=\" + req.query.id;\n"
                "db.query(q);\n"
                "db.query(\"SELECT * FROM t WHERE id=?\", [id]);\n"
                "const n = parseInt(req.query.n);\n"
                "db.query(\"SELECT * FROM t WHERE n=\" + n);\n",
                encoding="utf-8")
            findings = blitz.scan_js_sqli(root)
            self.assertTrue(findings)
            lines = {f.get("line") for f in findings}
            self.assertNotIn(3, lines)

    def test_main_filters_static_require(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "app.js"
            src.write_text("const x = require('express');\n"
                           "require(req.query.p);\n", encoding="utf-8")
            data = {"findings": [
                {"type": "Local file inclusion", "file": str(src), "line": 1},
                {"type": "Local file inclusion", "file": str(src), "line": 2},
            ]}
            inp = root / "in.json"
            inp.write_text(json.dumps(data), encoding="utf-8")
            out = root / "out.json"
            rc = blitz.main([str(inp), "--source-root", str(root),
                             "--out", str(out)])
            self.assertEqual(rc, 0)
            kept = json.loads(out.read_text(encoding="utf-8"))
            text = json.dumps(kept)
            self.assertIn('"line": 2', text)


class ReproTests(unittest.TestCase):
    def record(self):
        return {
            "command": [sys.executable, "-c", "print('pwned')"],
            "negative_control_command": [sys.executable, "-c", "print('safe')"],
            "expected": {
                "exit_code": 0,
                "stdout_sha256": hashlib.sha256(b"pwned\n").hexdigest(),
            },
            "timeout_seconds": 10,
        }

    def test_run_record_pass_and_mismatch(self):
        result = repro.run_record(self.record())
        self.assertTrue(result.get("ok") or result.get("verdict") == "PASS", result)
        bad = self.record()
        bad["expected"]["stdout_sha256"] = "0" * 64
        result = repro.run_record(bad)
        self.assertFalse(result.get("ok"))

    def test_control_must_be_inert(self):
        rec = self.record()
        rec["negative_control_command"] = rec["command"]
        result = repro.run_record(rec)
        self.assertFalse(result.get("ok"))

    def test_capture_expected_and_argv(self):
        rec = self.record()
        rec["expected"] = {}
        filled = repro.capture_expected(rec)
        self.assertIn("stdout_sha256", filled["expected"])
        self.assertEqual(repro._argv("echo hi", "x"), ["echo", "hi"])
        with self.assertRaises(ValueError):
            repro._argv([], "x")
        with self.assertRaises(ValueError):
            repro._argv(42, "x")

    def test_self_test_and_main_bad_input(self):
        self.assertEqual(repro.cmd_self_test(), 0)
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "rec.json"
            p.write_text(json.dumps(self.record()), encoding="utf-8")
            self.assertEqual(repro.main(["run", str(p)]), 0)
            p.write_text("{bad", encoding="utf-8")
            self.assertEqual(repro.main(["run", str(p)]), 2)


class BenchTests(unittest.TestCase):
    def test_compare_render_mint(self):
        cur = {"date": "2026-12-28",
               "web3": {"primary_recall": 0.9, "label_precision": 0.8,
                        "cases": 15},
               "bitsec": {"recall_at_5": 0.5, "queries": 150}}
        prev = {"web3": {"primary_recall": 0.9375, "label_precision": 0.8},
                "bitsec": {"recall_at_5": 0.59}}
        drops = bench.compare(cur, prev)
        self.assertEqual(len(drops), 2)
        self.assertEqual(bench.compare(cur, None), [])
        cur["drops"] = drops
        md = bench.render_md(cur)
        self.assertIn("0.9", md)
        self.assertIn("Aha Card", md)
        cur["drops"] = []
        self.assertIn("No drop", bench.render_md(cur))
        with tempfile.TemporaryDirectory() as tmp:
            path = bench.mint_card(drops, "2026-12-28", out_dir=Path(tmp))
            card = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(card["status"], "proposed")

    def test_previous_result_and_self_test(self):
        self.assertEqual(bench.cmd_self_test(), 0)
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            self.assertIsNone(bench.previous_result(out))
            (out / "2026-12-27.json").write_text(
                json.dumps({"date": "2026-12-27"}), encoding="utf-8")
            (out / "2026-12-28.json").write_text(
                json.dumps({"date": "2026-12-28"}), encoding="utf-8")
            self.assertEqual(bench.previous_result(out)["date"], "2026-12-28")


class SkillScanTests(unittest.TestCase):
    def test_parse_baseline(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "baseline.txt"
            p.write_text('- id: "E1"\n  path: "skills/curated/x/**"\n  reason: "fp"\n',
                         encoding="utf-8")
            rules = scan.parse_baseline(p)
            self.assertTrue(rules)


class ArchiveProbeTests(unittest.TestCase):
    def test_summarize_and_probe_mocked(self):
        result = {"endpoint": "https://rpc.example", "block": 15000000,
                  "archive": True,
                  "checks": {"balance": {"result": "0x0"},
                             "block": {"result": {"number": "0x1", "hash": "0xabc"}},
                             "bad": {"error": {"code": -1, "message": "no"}}}}
        text = probe.summarize(result)
        self.assertIn("15000000", text)
        with mock.patch.object(probe, "rpc", return_value={"result": "0x1"}):
            out = probe.probe("https://rpc.example", 15000000, 1.0)
            self.assertTrue(out)


if __name__ == "__main__":
    unittest.main()


idor = load("idor")
race = load("race")
jsast = load("jsast")
probe_mod = load("probe")
crawl = load("deep_crawl")
media = load("evidence_media")


def resp(status, body):
    return {"status": status, "body": body, "body_text": body, "length": len(body),
            "error": None,
            "sha256": hashlib.sha256(body.encode()).hexdigest()}


class IdorJudgeTests(unittest.TestCase):
    def test_candidate_and_public_and_blocked(self):
        body = "victim invoice total 100 " * 10
        cand, reason, sims = idor.judge(
            resp(200, body), resp(200, body), resp(401, "login"),
            0.9, 50)
        self.assertTrue(cand, reason)
        cand, _, _ = idor.judge(resp(200, body), resp(200, body),
                                resp(200, body), 0.9, 50)
        self.assertFalse(cand)
        cand, _, _ = idor.judge(resp(403, "no"), resp(200, body),
                                resp(401, "login"), 0.9, 50)
        self.assertFalse(cand)
        self.assertEqual(idor.similarity(resp(200, body), resp(200, body)), 1.0)


class RacePureTests(unittest.TestCase):
    def test_parse_success_status(self):
        self.assertEqual(race.parse_success_status("200,201"), {200, 201})
        self.assertEqual(race.parse_success_status("200-202"), {200, 201, 202})
        with self.assertRaises(ValueError):
            race.parse_success_status("99-100")
        with self.assertRaises(ValueError):
            race.parse_success_status("abc")

    def test_hpack_roundtrip_helpers(self):
        self.assertTrue(race._hpack_str("hello"))
        self.assertTrue(race._hpack_literal("x-test", "v"))
        frame = race._h2_frame(0x1, 0x4, 1, b"payload")
        self.assertIn(b"payload", frame)


class JsastTests(unittest.TestCase):
    def test_normalize_and_endpoints(self):
        self.assertEqual(
            jsast.normalize_endpoint("https://x.test/api/users/${id}?a=1"),
            "/api/users/{param}")
        self.assertIsNone(jsast.normalize_endpoint("/static/app.js"))
        eps = jsast.endpoints_from_text(
            'fetch("/api/orders"); axios.get("/api/users/1")')
        self.assertTrue(eps)

    def test_analyze_own(self):
        out = jsast.analyze('fetch("/api/orders"); const s = "hello";')
        self.assertTrue(out)


class ProbePureTests(unittest.TestCase):
    def test_hash_and_receipt(self):
        h1 = probe_mod.request_hash("GET", "https://x.test/a")
        h2 = probe_mod.request_hash("GET", "https://x.test/a")
        self.assertEqual(h1, h2)
        self.assertNotEqual(h1, probe_mod.request_hash("POST", "https://x.test/a"))
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "receipts.jsonl"
            probe_mod.write_receipt(p, {"ts": 123, "id": "r1"})
            self.assertTrue(p.exists())


class CrawlMediaPureTests(unittest.TestCase):
    def test_redactions(self):
        out = crawl.redact_value("secret-value")
        self.assertEqual(out["length"], 12)
        self.assertNotIn("secret", json.dumps(out))
        url = media.redact_url("https://x.test/cb?token=abc&page=2")
        self.assertNotIn("abc", url)
        self.assertIn("page=2", url)
        text = media.redact("password=hunter2")
        self.assertNotIn("hunter2", text)
