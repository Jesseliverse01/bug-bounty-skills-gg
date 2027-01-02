"""Value wave: spore swarm, receipts, spend, metalearner,
judge advisory, provider routing. Fixture/local only."""
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import judge_rubric  # noqa: E402
import mcp_server  # noqa: E402
import metalearner  # noqa: E402
import provider_router  # noqa: E402
import receipts  # noqa: E402
import spend_ledger  # noqa: E402
import spore_swarm  # noqa: E402


class SporeSwarmTest(unittest.TestCase):
    def test_decompose_and_recompose(self):
        out = spore_swarm.run_swarm({
            "objective": "hunt",
            "fragments": [{"id": "a", "title": "auth"},
                          {"id": "b", "title": "oracle"}],
            "results": {
                "a": {"status": "done", "detail": "ok"},
                "b": {"status": "done", "detail": "ok"}}})
        self.assertEqual(out["verdict"], "recomposed")
        self.assertEqual(out["completeness"], 1.0)

    def test_threshold_stop_incomplete(self):
        out = spore_swarm.run_swarm({
            "objective": "hunt", "threshold": 0.7,
            "fragments": [{"id": "a", "title": "x"},
                          {"id": "b", "title": "y"}],
            "results": {"a": {"status": "done"}}})
        self.assertEqual(out["verdict"], "incomplete")
        self.assertIn("b", out["incomplete"])

    def test_recursive_branching_bounded(self):
        def executor(spore):
            if spore["depth"] < 5:
                return {"status": "blocked",
                        "detail": "wall",
                        "subfragments": [
                            {"title": "smaller"}]}
            return {"status": "done"}
        out = spore_swarm.run_swarm(
            {"objective": "hunt", "max_depth": 2,
             "max_rounds": 5,
             "fragments": [{"id": "a", "title": "big"}]},
            executor=executor)
        depths = [s["depth"] for s in out["spores"]]
        self.assertLessEqual(max(depths), 2)
        self.assertTrue(out["branched"])

    def test_branch_children_can_complete(self):
        results = {
            "a": {"status": "blocked",
                  "subfragments": [{"id": "a1",
                                    "title": "part"}]},
            "a1": {"status": "done"}}
        out = spore_swarm.run_swarm(
            {"objective": "hunt",
             "fragments": [{"id": "a", "title": "big"}],
             "results": results})
        self.assertEqual(out["verdict"], "recomposed")

    def test_batch_shared_budget(self):
        goals = [{"name": f"g{i}", "objective": "hunt",
                  "fragments": [{"id": "a", "title": "x"}],
                  "results": {"a": {"status": "done",
                                    "cost": 1.0}}}
                 for i in range(3)]
        out = spore_swarm.batch_goals(
            {"goals": goals, "budget": {"max_calls": 2}})
        verdicts = [g["verdict"] for g in out["goals"]]
        self.assertEqual(verdicts[2], "not-run")
        self.assertEqual(out["spent"]["calls"], 2)


class ReceiptsTest(unittest.TestCase):
    def test_idempotency(self):
        book = receipts.ReceiptBook()
        receipt = receipts.make_receipt(
            "run1", "att1", "hunt", "done", "ok",
            {"cost": 1.5})
        first = book.add(receipt)
        second = book.add(receipt)
        self.assertTrue(first["recorded"])
        self.assertTrue(second["duplicate"])
        self.assertEqual(len(book), 1)
        self.assertEqual(book.totals()["cost"], 1.5)

    def test_audit_export_contents(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.zip"
            receipt = receipts.make_receipt(
                "run1", "att1", "hunt", "done")
            out = receipts.audit_export(
                {"run_id": "run1", "lane": "web3",
                 "status": "draft-ready",
                 "completed": ["hunt"],
                 "proof": "dual-run-twice"},
                [receipt], path)
            self.assertTrue(out["ok"])
            with zipfile.ZipFile(path) as archive:
                names = archive.namelist()
            self.assertEqual(
                sorted(names),
                ["manifest.json", "receipts.json",
                 "state.json", "summary.md"])

    def test_replay_child_budget_inheritance(self):
        parent = {"run_id": "run1", "steps": 10,
                  "caps": {"max_steps": 60,
                           "max_cost": 50.0,
                           "max_tokens": 1000,
                           "max_wall_seconds": 3600},
                  "usage": {"cost": 20.0, "tokens": 400,
                            "seconds": 600},
                  "entries": [{"hash": "abc123"}],
                  "completed": ["precheck"]}
        out = receipts.replay_child(parent)
        child = out["state"]
        self.assertFalse(out["budget_reset"])
        self.assertEqual(child["caps"]["max_cost"], 30.0)
        self.assertEqual(child["caps"]["max_steps"], 50)
        self.assertEqual(
            child["lineage"]["parent_run_id"], "run1")
        self.assertEqual(
            child["lineage"]["parent_last_hash"], "abc123")

    def test_shared_memory_eligible_only(self):
        good = receipts.make_receipt(
            "run1", "att1", "hunt", "done")
        bad = receipts.make_receipt(
            "run1", "att2", "hunt", "blocked")
        out = receipts.shared_memory_add([], good, "lesson")
        self.assertTrue(out["recorded"])
        out2 = receipts.shared_memory_add(
            out["store"], bad, "lesson2")
        self.assertFalse(out2["recorded"])
        self.assertEqual(len(out2["store"]), 1)


class SpendLedgerTest(unittest.TestCase):
    def test_reserve_settle_reconcile(self):
        ledger = spend_ledger.SpendLedger(cap_cost=10.0,
                                          cap_tokens=1000)
        reserved = ledger.reserve(4.0, 400, provider="venice")
        self.assertEqual(reserved["verdict"], "reserved")
        settled = ledger.settle(
            reserved["reservation_id"], 3.0, 300)
        self.assertEqual(settled["row"]["cost_delta"], -1.0)
        self.assertEqual(
            ledger.totals()["remaining_cost"], 7.0)
        self.assertEqual(
            ledger.per_provider()["venice"]["calls"], 1)

    def test_unknown_cost_stops_dispatch(self):
        ledger = spend_ledger.SpendLedger(cap_cost=10.0)
        out = ledger.reserve(None, 100)
        self.assertEqual(out["verdict"], "refused")
        self.assertEqual(out["dispatch"], "NOT RUN")

    def test_reserve_over_cap_refused(self):
        ledger = spend_ledger.SpendLedger(cap_cost=5.0)
        ledger.reserve(4.0, 10)
        out = ledger.reserve(2.0, 10)
        self.assertEqual(out["verdict"], "refused")


class MetalearnerTest(unittest.TestCase):
    def test_below_floor_no_learning(self):
        obs = [{"strategy": "a", "success": True}] * 10
        out = metalearner.learn({"observations": obs})
        self.assertEqual(out["verdict"],
                         "insufficient-evidence")
        self.assertIsNone(out["recommendation"])

    def test_wilson_ranking(self):
        obs = ([{"strategy": "proven", "success": True}] * 27
               + [{"strategy": "proven", "success": False}] * 3
               + [{"strategy": "lucky", "success": True}] * 30)
        out = metalearner.learn({"observations": obs})
        self.assertEqual(out["ranked"][0]["strategy"], "lucky")
        self.assertGreater(
            metalearner.wilson_lower(27, 30),
            metalearner.wilson_lower(3, 30))

    def test_level_evidence_never_promotes(self):
        obs = [{"strategy": "a", "success": True}] * 40
        out = metalearner.level_evidence(
            {"observations": obs})
        self.assertTrue(out["evidence_floor_met"])
        self.assertIn("never auto-promotes", out["promotion"])


class JudgeRubricTest(unittest.TestCase):
    def test_advisory_only_severity_preserved(self):
        out = judge_rubric.score({"finding": {
            "severity": "High", "impact": 5,
            "repro_steps": ["a", "b"],
            "evidence": {"tx": "0x1"},
            "summary": 5,
            "dupe_verdict": "clear"}})
        self.assertTrue(out["advisory_only"])
        self.assertFalse(out["is_gate"])
        self.assertEqual(out["severity"], "High")
        self.assertEqual(out["band"], "strong")


class ProviderRouterTest(unittest.TestCase):
    def test_local_never_falls_back(self):
        out = provider_router.route(
            {"local": True},
            env={"VENICE_API_KEY": "x"})
        self.assertEqual(out["verdict"], "not-run")
        self.assertEqual(out["provider"], "local")

    def test_route_configured_provider(self):
        out = provider_router.route(
            {"tier": "strong"},
            env={"OPENROUTER_API_KEY": "x",
                 "VULNEXGG_MODEL_STRONG": "m"})
        self.assertEqual(out["provider"], "openrouter")
        self.assertTrue(out["model_configured"])

    def test_dispatch_reserve_settle_mock(self):
        def transport(routed, bundle):
            return {"output": "ok", "cost": 0.5,
                    "tokens": 100}
        out = provider_router.dispatch(
            {"est_cost": 1.0, "est_tokens": 200,
             "cap_cost": 10.0},
            transport=transport,
            env={"VENICE_API_KEY": "x"})
        self.assertEqual(out["verdict"], "dispatched")
        self.assertEqual(
            out["per_provider"]["venice"]["cost"], 0.5)

    def test_dispatch_unknown_cost_never_calls(self):
        called = []
        def transport(routed, bundle):
            called.append(True)
            return {"output": "ok"}
        out = provider_router.dispatch(
            {"est_cost": None, "est_tokens": 10},
            transport=transport,
            env={"VENICE_API_KEY": "x"})
        self.assertEqual(out["verdict"], "refused")
        self.assertEqual(called, [])

    def test_dispatch_no_transport_not_run(self):
        out = provider_router.dispatch(
            {}, env={"VENICE_API_KEY": "x"})
        self.assertEqual(out["verdict"], "not-run")


class McpSurfaceTest(unittest.TestCase):
    def test_tool_count_and_no_submit(self):
        self.assertEqual(len(mcp_server.TOOLS), 351)
        self.assertNotIn("submit", mcp_server.TOOLS)
        for name in ("spore_run", "batch_goals",
                     "audit_export", "replay_child",
                     "spend_ledger", "metalearner_learn",
                     "judge_score", "provider_dispatch"):
            self.assertIn(name, mcp_server.TOOLS)


if __name__ == "__main__":
    unittest.main()


class CliAndEdgeTest(unittest.TestCase):
    def _bundle_file(self, tmp, bundle):
        import json as _json
        path = Path(tmp) / "bundle.json"
        path.write_text(_json.dumps(bundle), encoding="utf-8")
        return str(path)

    def test_cli_mains(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = {"objective": "hunt",
                      "fragments": [{"id": "a", "title": "x"}],
                      "results": {"a": {"status": "done"}}}
            path = self._bundle_file(tmp, bundle)
            self.assertEqual(
                spore_swarm.main(["run", "--bundle", path]), 0)
            self.assertEqual(
                spore_swarm.main(
                    ["decompose", "--bundle", path]), 0)
            batch = self._bundle_file(
                tmp, {"goals": [bundle]})
            self.assertEqual(
                spore_swarm.main(["batch", "--bundle", batch]),
                0)
            self.assertEqual(
                judge_rubric.main(["--bundle", path]), 0)
            self.assertEqual(
                metalearner.main(["learn", "--bundle", path]),
                0)
            self.assertEqual(
                metalearner.main(
                    ["evidence", "--bundle", path]), 0)
            self.assertEqual(
                provider_router.main(
                    ["route", "--bundle", path]), 0)
            self.assertEqual(
                provider_router.main(
                    ["dispatch", "--bundle", path]), 0)
            ledger_path = self._bundle_file(
                tmp, {"action": "totals"})
            self.assertEqual(
                spend_ledger.main(["--bundle", ledger_path]), 0)
            replay = self._bundle_file(
                tmp, {"state": {"run_id": "r", "caps": {},
                                "usage": {}, "entries": []}})
            self.assertEqual(
                receipts.main(["replay", "--bundle", replay]),
                0)
            memory = self._bundle_file(tmp, {
                "store": [],
                "receipt": receipts.make_receipt(
                    "r", "a1", "hunt", "done"),
                "lesson": "masked lesson"})
            self.assertEqual(
                receipts.main(["memory", "--bundle", memory]),
                0)
            export = self._bundle_file(tmp, {
                "state": {"run_id": "r"}, "receipts": []})
            self.assertEqual(
                receipts.main(["export", "--bundle", export,
                               "--out",
                               str(Path(tmp) / "a.zip")]), 0)

    def test_spore_reject_paths(self):
        self.assertEqual(spore_swarm.decompose(
            {})["verdict"], "refused")
        self.assertEqual(spore_swarm.decompose({
            "fragments": [{"id": "a", "title": "x"},
                          {"id": "a", "title": "y"}]}
        )["verdict"], "rejected")
        self.assertEqual(spore_swarm.decompose({
            "fragments": [{"title": "x", "weight": 0}]}
        )["verdict"], "rejected")
        self.assertEqual(spore_swarm.run_swarm({
            "fragments": [{"title": "x"}],
            "threshold": 2})["verdict"], "rejected")
        self.assertEqual(spore_swarm.batch_goals(
            {})["verdict"], "refused")
        out = spore_swarm.decompose(
            {"objective": "hunt; auth; oracle"})
        self.assertEqual(out["count"], 2)

    def test_receipts_edges(self):
        with self.assertRaises(ValueError):
            receipts.make_receipt("r", "", "hunt", "done")
        with self.assertRaises(ValueError):
            receipts.make_receipt(
                "r", "a", "hunt", "done",
                "api_key=supersecretvalue")
        with tempfile.TemporaryDirectory() as tmp:
            book = receipts.ReceiptBook()
            book.add(receipts.make_receipt(
                "r", "a1", "hunt", "done"))
            path = Path(tmp) / "book.json"
            book.save(path)
            loaded = receipts.ReceiptBook.load(path)
            self.assertEqual(len(loaded), 1)
        secret_lesson = receipts.shared_memory_add(
            [], receipts.make_receipt("r", "a1", "hunt",
                                      "done"),
            "password=hunter2hunter2")
        self.assertFalse(secret_lesson["recorded"])

    def test_spend_ledger_edges(self):
        ledger = spend_ledger.SpendLedger(cap_cost=5.0,
                                          cap_tokens=100)
        self.assertEqual(
            ledger.reserve(-1, 10)["verdict"], "refused")
        self.assertEqual(
            ledger.reserve(1, 1000)["verdict"], "refused")
        reserved = ledger.reserve(2.0, 50)
        released = ledger.release(reserved["reservation_id"])
        self.assertEqual(released["verdict"], "released")
        self.assertEqual(
            ledger.settle("nope", 1, 1)["verdict"],
            "unknown-reservation")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ledger.json"
            persisted = spend_ledger.SpendLedger(
                cap_cost=5.0, path=path)
            persisted.reserve(1.0, 10)
            loaded = spend_ledger.SpendLedger.load(
                path, cap_cost=5.0)
            self.assertEqual(
                loaded.totals()["reserved_cost"], 1.0)
        action = spend_ledger.ledger_action(
            {"action": "reserve", "est_cost": 1.0,
             "est_tokens": 10, "cap_cost": 5.0})
        self.assertEqual(action["verdict"], "reserved")

    def test_provider_edges(self):
        local = provider_router.route(
            {"local": True},
            env={"VULNEXGG_LOCAL_MODEL_URL":
                 "http://127.0.0.1:11434"})
        self.assertEqual(local["provider"], "local")
        self.assertFalse(local["remote"])
        self.assertEqual(provider_router.route(
            {"tier": "huge"}, env={})["verdict"], "rejected")
        self.assertEqual(provider_router.route(
            {}, env={})["verdict"], "not-run")

        def boom(routed, bundle):
            raise RuntimeError("down")
        failed = provider_router.dispatch(
            {"est_cost": 1.0, "est_tokens": 10},
            transport=boom, env={"VENICE_API_KEY": "x"})
        self.assertEqual(failed["verdict"],
                         "transport-failed")

    def test_metalearner_edges(self):
        self.assertEqual(metalearner.wilson_lower(0, 0), 0.0)
        out = metalearner.learn({"observations": ["junk"]})
        self.assertEqual(out["verdict"],
                         "insufficient-evidence")
