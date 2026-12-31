import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import mcp_server  # noqa: E402
import traffic_native as tn  # noqa: E402

EXCHANGES = [
    {"account": "admin1", "role": "admin", "method": "GET",
     "url": "https://app.test/admin/users/42", "status": 200,
     "request_headers": {"Cookie": "session=SECRETADMIN"}},
    {"account": "user1", "role": "user", "method": "GET",
     "url": "https://app.test/admin/users/99", "status": 200,
     "request_headers": {"Cookie": "session=SECRETUSER"}},
    {"account": "user1", "role": "user", "method": "GET",
     "url": "https://app.test/api/me", "status": 200,
     "request_headers": {"Authorization": "Bearer TOK1"}},
    {"account": "anon", "role": "anonymous", "method": "GET",
     "url": "https://app.test/api/me", "status": 401},
]
RULE = {"id": "idor-owner-leak", "version": "1.0.0",
        "match": {"logic": "all", "conditions": [
            {"field": "status", "op": "status_class",
             "value": "2xx"},
            {"field": "body", "op": "contains",
             "value": "victim@example.test"}]}}


class GraphTests(unittest.TestCase):
    def test_graph_normalizes_and_redacts(self):
        snap = tn.build_graph(EXCHANGES)
        self.assertEqual(snap["verdict"], "graph-ready")
        self.assertIn("/admin/users/{id}", snap["endpoints"])
        blob = json.dumps(snap)
        self.assertNotIn("SECRETADMIN", blob)
        self.assertNotIn("TOK1", blob)

    def test_matrix_missing_cells_and_candidate(self):
        matrix = tn.build_graph(EXCHANGES)["matrix"]
        self.assertEqual(matrix["denominator"]["cells_total"], 6)
        self.assertGreater(matrix["denominator"]
                           ["cells_missing"], 0)
        self.assertTrue(matrix["candidates"])
        self.assertEqual(matrix["candidates"][0]["level"],
                         "potential")

    def test_shared_credential_flagged(self):
        snap = tn.build_graph([
            {"account": "a", "url": "https://x.test/a",
             "status": 200,
             "request_headers": {"Cookie": "s=SAME"}},
            {"account": "b", "url": "https://x.test/b",
             "status": 200,
             "request_headers": {"Cookie": "s=SAME"}}])
        self.assertTrue(snap["matrix"]["shared_credentials"])

    def test_har_ingest(self):
        har = {"log": {"entries": [{
            "request": {"method": "GET",
                        "url": "https://x.test/api/7",
                        "headers": [{"name": "Cookie",
                                     "value": "s=HARSECRET"}]},
            "response": {"status": 200, "headers": []}}]}}
        snap = tn.build_graph(har=har, account="user1")
        self.assertIn("/api/{id}", snap["endpoints"])
        self.assertNotIn("HARSECRET", json.dumps(snap))

    def test_empty_graph_incomplete(self):
        snap = tn.build_graph([])
        self.assertEqual(snap["verdict"], "incomplete")
        self.assertEqual(snap["stages"]["ingest"], "NOT RUN")


class RuleTests(unittest.TestCase):
    def test_canary_confirmed(self):
        result = tn.canary_verify(
            RULE,
            {"status": 403, "body": "denied"},
            {"status": 200,
             "body": "victim@example.test"})
        self.assertEqual(result["verdict"], "confirmed")
        self.assertEqual(result["level"], "proven")

    def test_canary_baseline_fires_not_confirmed(self):
        result = tn.canary_verify(
            RULE,
            {"status": 200,
             "body": "victim@example.test"},
            {"status": 200,
             "body": "victim@example.test"})
        self.assertEqual(result["verdict"], "not-confirmed")
        self.assertFalse(result["gates"]["baseline_silent"])

    def test_canary_missing_is_not_run(self):
        result = tn.canary_verify(RULE, None,
                                  {"status": 200})
        self.assertEqual(result["verdict"], "incomplete")
        self.assertEqual(result["stages"]["baseline"],
                         "NOT RUN")

    def test_invalid_rule_rejected(self):
        bad = {"id": "x", "version": "1", "match": {
            "conditions": [{"field": "nope", "op": "eq",
                            "value": "1"}]}}
        self.assertFalse(tn.validate_rule(bad)["ok"])
        self.assertEqual(tn.evaluate_rule(bad, {})["verdict"],
                         "invalid-rule")

    def test_pack_evaluation(self):
        pack = tn.evaluate_pack([RULE], [
            {"status": 200,
             "body": "victim@example.test"},
            {"status": 404, "body": ""}])
        self.assertEqual(pack["rules"][0]["hits"], [0])


class NodeTests(unittest.TestCase):
    def setUp(self):
        self.node = tn.node_identity("11" * 32)
        self.controller = tn.node_identity("22" * 32)

    def test_pairing_pinned_and_tofu(self):
        req = tn.pairing_request(self.node, ["health"],
                                 vantage="vps-eu", now=1000)
        pinned = tn.verify_pairing(
            req, self.node["fingerprint"], now=1001)
        self.assertEqual(pinned["verdict"], "paired")
        self.assertEqual(pinned["trust"], "pinned")
        tofu = tn.verify_pairing(req, None, now=1001)
        self.assertEqual(tofu["trust"], "tofu-unpinned")

    def test_pairing_tamper_refused(self):
        req = tn.pairing_request(self.node, now=1000)
        req["capabilities"] = ["everything"]
        self.assertEqual(
            tn.verify_pairing(req, now=1001)["verdict"],
            "refused")

    def test_task_execute_replay_and_allowlist(self):
        seen = set()
        task = tn.sign_task(self.controller,
                            self.node["node_id"], "echo",
                            {"text": "hi"}, now=1000)
        done = tn.execute_task(
            task, self.controller["public_key"], seen,
            now=1001)
        self.assertEqual(done["verdict"], "executed")
        again = tn.execute_task(
            task, self.controller["public_key"], seen,
            now=1002)
        self.assertEqual(again["reason"], "replay")
        bad = tn.sign_task(self.controller,
                           self.node["node_id"], "shell",
                           {}, now=1000)
        refused = tn.execute_task(
            bad, self.controller["public_key"], set(),
            now=1001)
        self.assertEqual(refused["verdict"], "refused")
        self.assertIn("NOT RUN", refused["reason"])

    def test_signed_result_verifies(self):
        task = tn.sign_task(self.controller,
                            self.node["node_id"], "health",
                            {}, now=1000)
        done = tn.execute_task(
            task, self.controller["public_key"], set(),
            now=1001)
        signed = tn.sign_result(self.node, done)
        self.assertEqual(tn.verify_result(
            self.node["public_key"], signed)["verdict"],
            "verified")
        signed["result_hash"] = "tampered"
        self.assertEqual(tn.verify_result(
            self.node["public_key"], signed)["verdict"],
            "refused")

    def test_auto_pipeline_denominator(self):
        req = tn.pairing_request(self.node, now=1000)
        out = tn.auto_pipeline({
            "exchanges": EXCHANGES, "rule": RULE,
            "baseline": {"status": 403, "body": "no"},
            "attack": {"status": 200,
                       "body": "victim@example.test"},
            "pairing": req,
            "expected_fingerprint": self.node["fingerprint"]})
        # pairing expiry uses wall clock in auto; graph and
        # canary still run regardless of pairing verdict
        self.assertEqual(out["stages"]["session-graph"], "run")
        self.assertEqual(out["canary"]["verdict"], "confirmed")
        empty = tn.auto_pipeline({})
        self.assertEqual(empty["verdict"], "incomplete")
        self.assertEqual(empty["denominator"]["stages_run"], 0)

    def test_mcp_registered(self):
        for name in ("session_graph", "traffic_rule_eval",
                     "traffic_canary", "node_pair_verify",
                     "traffic_auto"):
            self.assertIn(name, mcp_server.TOOLS)
        self.assertEqual(len(mcp_server.TOOLS), 205)
        self.assertNotIn("submit", mcp_server.TOOLS)


if __name__ == "__main__":
    unittest.main()
