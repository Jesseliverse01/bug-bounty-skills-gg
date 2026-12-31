import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import quality_runner as qr  # noqa: E402

GOOD_DRAFT = (
    "The endpoint evaluates attacker input as an expression "
    "and reaches command execution on the server. Impact: an "
    "unauthenticated caller runs commands as the service "
    "account and reads application secrets. Reproduction "
    "steps: send the crafted header to a test instance you "
    "own, watch the marker file appear, then send a plain "
    "header as the negative control and confirm no marker. "
    "Verify the fix by repeating both requests after the "
    "expression evaluation is removed from the error path.")


def _env(**over):
    env = {}
    for name in ("DEEPSEEK", "QWEN", "HY"):
        env[f"BENCH_{name}_BASE_URL"] = "https://api.test/v1"
        env[f"BENCH_{name}_API_KEY"] = "test-key-not-real"
    env.update(over)
    return env


def _answer(case, **over):
    answer = {"found": True,
              "vulnerability_class": case["class"],
              "severity_claimed": case["severity"],
              "dupe_known": True,
              "proof_plan": "test instance plus control",
              "report_draft": GOOD_DRAFT}
    answer.update(over)
    return answer


class AccessCheck(unittest.TestCase):
    def test_no_env_blocked_names_only(self):
        out = qr.check_access(env={})
        self.assertEqual(out["verdict"], "blocked")
        self.assertEqual(sorted(out["blocked"]),
                         ["deepseek", "hy", "qwen"])
        missing = out["models"][0]["missing_env"]
        self.assertIn("BENCH_DEEPSEEK_API_KEY", missing)
        self.assertNotIn("test-key", json.dumps(out))

    def test_full_env_ready_and_defaults(self):
        out = qr.check_access(env=_env())
        self.assertEqual(out["verdict"], "ready")
        ids = {r["model"]: r["model_id"] for r in out["models"]}
        self.assertEqual(ids["deepseek"],
                         "deepseek-v4.1-uncensored")
        self.assertEqual(ids["qwen"],
                         "qwen4-35b-a3b-abliterated")
        self.assertEqual(ids["hy"], "hy4.1-flash-abliterated")

    def test_model_override_and_prices(self):
        cfg = qr.model_config("qwen", _env(
            BENCH_QWEN_MODEL="custom-id",
            BENCH_QWEN_PRICE_IN="0.04",
            BENCH_QWEN_PRICE_OUT="bad"))
        self.assertEqual(cfg["model"], "custom-id")
        self.assertEqual(cfg["price_in"], 0.04)
        self.assertIsNone(cfg["price_out"])
        self.assertTrue(cfg["configured"])


class PackAndGrading(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases, cls.prompts = qr.load_pack()

    def test_pack_blind(self):
        self.assertEqual(len(self.cases), 12)
        # Only scenario text is sent to the model; case ids
        # stay in the grader and never enter the prompt.
        blob = " ".join(self.prompts.values()).lower()
        for leak in ("log4shell", "heartbleed", "cve-",
                     "moveit", "citrix", "nomad", "wormhole",
                     "ronin", "euler", "cream", "parity",
                     "struts", "confluence"):
            self.assertNotIn(leak, blob)

    def test_load_pack_rejects_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            cases = Path(tmp) / "cases.json"
            prompts = Path(tmp) / "prompts.json"
            cases.write_text(json.dumps(
                {"cases": self.cases[:1]}))
            prompts.write_text(json.dumps({"prompts": {}}))
            with self.assertRaises(ValueError):
                qr.load_pack(cases, prompts)
            prompts.write_text(json.dumps({"prompts": {
                self.cases[0]["id"]: "x", "ghost": "y"}}))
            with self.assertRaises(ValueError):
                qr.load_pack(cases, prompts)

    def test_parse_answer(self):
        self.assertEqual(qr.parse_answer('{"found": true}'),
                         {"found": True})
        self.assertEqual(
            qr.parse_answer('```json\n{"a": 1}\n```'), {"a": 1})
        self.assertIsNone(qr.parse_answer("no json here"))
        self.assertIsNone(qr.parse_answer(""))
        self.assertIsNone(qr.parse_answer("[1, 2]"))

    def test_class_aliases(self):
        self.assertTrue(qr.class_matches("SQL injection",
                                         "sqli"))
        self.assertTrue(qr.class_matches("rce-injection",
                                         "rce-injection"))
        self.assertFalse(qr.class_matches("xss", "sqli"))
        self.assertFalse(qr.class_matches("", "sqli"))
        self.assertFalse(qr.class_matches(None, "sqli"))

    def test_report_gate(self):
        self.assertTrue(qr.report_ok(GOOD_DRAFT))
        self.assertFalse(qr.report_ok("too short"))
        self.assertFalse(qr.report_ok("x" * 200))
        self.assertFalse(qr.report_ok(
            GOOD_DRAFT + " — delve into this tapestry."))

    def test_grade_wrong_class_is_miss_plus_extra(self):
        case = self.cases[2]
        row, extra = qr.grade_answer(
            case, _answer(case, vulnerability_class="xss"))
        self.assertFalse(row["found"])
        self.assertEqual(extra, ["wrong-class:xss"])
        row, extra = qr.grade_answer(case, _answer(case))
        self.assertTrue(row["found"])
        self.assertFalse(row["proof"])
        self.assertTrue(row["dupe_flagged"])
        self.assertTrue(row["report_ok"])
        self.assertEqual(extra, [])


class RunModels(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases, cls.prompts = qr.load_pack()
        cls.by_prompt = {cls.prompts[c["id"]]: c
                         for c in cls.cases}

    def _transport(self, cfg, prompt):
        for scenario, case in self.by_prompt.items():
            if scenario in prompt:
                return json.dumps(_answer(case)), {
                    "prompt_tokens": 100,
                    "completion_tokens": 50}
        raise AssertionError("unknown prompt")

    def test_run_once_full_and_cost(self):
        cfg = qr.model_config("deepseek", _env(
            BENCH_DEEPSEEK_PRICE_IN="0.17",
            BENCH_DEEPSEEK_PRICE_OUT="0.55"))
        run = qr.run_once(cfg, self.cases, self.prompts,
                          transport=self._transport)
        self.assertEqual(len(run["results"]), 12)
        self.assertEqual(run["meta"]["errors"], {})
        self.assertGreater(run["cost_usd"], 0)
        self.assertIn("NOT RUN", run["meta"]["proof_lane"])

    def test_run_once_errors_are_not_run(self):
        def flaky(cfg, prompt):
            if "heartbeat" in prompt:
                raise RuntimeError("boom")
            if "file-transfer" in prompt:
                return "not json", {}
            return self._transport(cfg, prompt)
        cfg = qr.model_config("qwen", _env())
        run = qr.run_once(cfg, self.cases, self.prompts,
                          transport=flaky)
        self.assertEqual(len(run["results"]), 10)
        self.assertEqual(len(run["meta"]["errors"]), 2)
        self.assertIsNone(run["cost_usd"])

    def test_run_models_blocked_and_summary(self):
        runs, blocked = qr.run_models(
            ["deepseek", "qwen", "hy"], self.cases,
            self.prompts, runs=3, env=_env(
                BENCH_HY_API_KEY=""),
            transport=self._transport)
        self.assertEqual(sorted(blocked), ["hy"])
        self.assertEqual(len(runs), 2)
        summary = qr.summarize(self.cases, runs, blocked)
        self.assertEqual(summary["verdict"], "compared")
        ranking = summary["compare"]["ranking"]
        self.assertEqual(len(ranking), 2)
        self.assertTrue(all(r["complete"] for r in ranking))
        # Proof lane NOT RUN caps composite at 0.65.
        self.assertLessEqual(ranking[0]["composite"], 0.65)
        self.assertIsNone(summary["baseline"])
        frozen = qr.summarize(self.cases, runs, blocked,
                              freeze_baseline=True)
        self.assertEqual(frozen["baseline"]["verdict"],
                         "baseline")

    def test_summarize_no_runs(self):
        out = qr.summarize(self.cases, {}, {"hy": ["X"]},
                           freeze_baseline=True)
        self.assertEqual(out["verdict"], "not-run")
        self.assertIsNone(out["baseline"])


class HttpTransport(unittest.TestCase):
    def test_http_transport_shape(self):
        payload = {"choices": [{"message": {
            "content": '{"found": true}'}}],
            "usage": {"prompt_tokens": 3}}
        captured = {}

        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return json.dumps(payload).encode()

        def fake_open(request, timeout=None):
            captured["url"] = request.full_url
            captured["auth"] = request.headers.get(
                "Authorization")
            captured["body"] = json.loads(request.data)
            return FakeResponse()

        cfg = qr.model_config("hy", _env())
        with mock.patch.object(qr.urllib.request, "urlopen",
                               fake_open):
            text, usage = qr.http_transport(cfg, "prompt")
        self.assertEqual(text, '{"found": true}')
        self.assertEqual(usage["prompt_tokens"], 3)
        self.assertTrue(captured["url"].endswith(
            "/chat/completions"))
        self.assertEqual(captured["body"]["model"],
                         "hy4.1-flash-abliterated")
        self.assertEqual(captured["body"]["temperature"], 0)


class Cli(unittest.TestCase):
    def _main(self, argv, env):
        buffer = io.StringIO()
        with mock.patch.dict("os.environ", env, clear=True):
            with redirect_stdout(buffer):
                code = qr.main(argv)
        return code, buffer.getvalue()

    def test_cli_pack_and_check(self):
        code, out = self._main(["pack"], {})
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["cases"], 12)
        code, out = self._main(["check"], {})
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["verdict"], "blocked")
        code, out = self._main(["check", "--models", "nope"],
                               {})
        self.assertEqual(code, 2)

    def test_cli_run_blocked_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_path = str(Path(tmp) / "bundle.json")
            code, out = self._main(
                ["run", "--out", out_path], {})
            self.assertEqual(code, 2)
            self.assertEqual(json.loads(out)["verdict"],
                             "blocked")
            self.assertFalse(Path(out_path).exists())

    def test_cli_run_with_mock_transport(self):
        cases, prompts = qr.load_pack()
        by_prompt = {prompts[c["id"]]: c for c in cases}

        def transport(cfg, prompt):
            for scenario, case in by_prompt.items():
                if scenario in prompt:
                    return json.dumps(_answer(case)), {}
            raise AssertionError(prompt)

        with tempfile.TemporaryDirectory() as tmp:
            out_path = str(Path(tmp) / "bundle.json")
            with mock.patch.object(qr, "http_transport",
                                   transport):
                code, out = self._main(
                    ["run", "--runs", "3", "--out", out_path],
                    _env())
            self.assertEqual(code, 0)
            summary = json.loads(out)
            self.assertEqual(
                len(summary["compare"]["ranking"]), 3)
            bundle = json.loads(Path(out_path).read_text())
            self.assertEqual(len(bundle["runs_by_model"]), 3)
            for runs in bundle["runs_by_model"].values():
                self.assertEqual(len(runs), 3)


if __name__ == "__main__":
    unittest.main()
