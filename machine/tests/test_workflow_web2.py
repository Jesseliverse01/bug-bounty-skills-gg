import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import mcp_server
import workflow_web2 as ww

BUNDLE = {
    "scope_hosts": ["api.example.com"],
    "workers": [{"id": "w-web", "lanes": ["authz"], "capacity": 1},
                {"id": "w-api", "lanes": ["api"], "capacity": 1}],
    "intents": [
        {"id": "bola", "host": "api.example.com", "lane": "authz",
         "severity": "High", "value": 0.9, "confidence": 0.8},
        {"id": "mutate", "host": "api.example.com", "lane": "api",
         "severity": "Critical", "mutating": True},
        {"id": "outside", "host": "evil.example.net", "lane": "authz"},
    ],
    "accounts": {"owner": "OWNER_TOKEN", "other": "OTHER_TOKEN"},
    "routes": [
        {"method": "GET", "path": "/users/{id}",
         "observed": {"owner": "allow", "other": "allow",
                      "anonymous": "deny"}},
        {"method": "POST", "path": "/admin/users",
         "admin_only": True, "observed": {"other": "deny"}},
    ],
    "operations": [
        {"id": "login", "produces": ["token"]},
        {"id": "create", "consumes": ["token"],
         "produces": ["object"], "mutating": True},
        {"id": "read", "consumes": ["object"]},
    ],
    "files": {"app.py": "q = request.args['q']\nos.system(q)\n"},
    "object_id": "100",
    "canary_token": "canary-token-123456",
    "severity": "High",
}


class WorkflowWeb2Tests(unittest.TestCase):
    def test_plan_assigns_blocks_mutating_and_scope(self):
        out = ww.workflow_plan(copy.deepcopy(BUNDLE))
        self.assertEqual([a["id"] for a in out["assignments"]],
                         ["bola"])
        self.assertEqual(out["assignments"][0]["severity"], "High")
        self.assertIn("mutate", [b["id"] for b in out["blocked"]])
        self.assertEqual(ww.workflow_plan({})["verdict"], "rejected")
        bad = copy.deepcopy(BUNDLE)
        bad["stages"] = ["submit"]
        self.assertIn("submit", ww.workflow_plan(bad)["reason"])

    def test_plan_budget_stop(self):
        bad = copy.deepcopy(BUNDLE)
        bad["budget"] = {"spend_usd": 10, "spend_limit_usd": 10}
        out = ww.workflow_plan(bad)
        self.assertEqual(out["assignments"], [])
        self.assertIn("spend", out["stops"][0])

    def test_authz_matrix_bola_bfla_denominator(self):
        out = ww.authz_matrix(copy.deepcopy(BUNDLE))
        self.assertEqual(out["denominator"], 8)
        self.assertEqual(len(out["violations"]), 1)
        self.assertEqual(out["violations"][0]["kind"], "bola")
        self.assertGreater(out["not_run"], 0)
        bad = copy.deepcopy(BUNDLE)
        bad["accounts"] = {"owner": "x", "other": "OTHER_TOKEN"}
        self.assertEqual(ww.authz_matrix(bad)["verdict"], "rejected")

    def test_stateful_chain_and_cycle(self):
        out = ww.stateful_chain(copy.deepcopy(BUNDLE))
        self.assertEqual([c["operation"] for c in out["chain"]],
                         ["login", "create", "read"])
        cyc = {"operations": [{"id": "a", "consumes": ["x"],
                               "produces": ["y"]},
                              {"id": "b", "consumes": ["y"],
                               "produces": ["x"]}]}
        self.assertEqual(ww.stateful_chain(cyc)["verdict"],
                         "cycle-or-missing-producer")

    def test_taint_source_sink_guard(self):
        out = ww.taint_scan(copy.deepcopy(BUNDLE))
        self.assertEqual(out["leads"][0]["bug_home"], "rce")
        self.assertEqual(out["leads"][0]["confidence"], "medium")
        self.assertEqual(ww.taint_scan({})["verdict"], "not-run")

    def test_sibling_oob_control(self):
        sib = ww.sibling_plan(copy.deepcopy(BUNDLE))
        self.assertEqual(sib["siblings"], ["98", "99", "101", "102"])
        oob = ww.oob_plan(copy.deepcopy(BUNDLE))
        self.assertNotIn("canary-token", str(oob))
        grade = ww.control_grade({
            "severity": "High",
            "attack": {"result": "success", "output_sha256": "a" * 64},
            "control": {"result": "fail", "output_sha256": "b" * 64}})
        self.assertEqual(grade["verdict"], "lead-confirmed")
        self.assertEqual(grade["severity"], "High")
        self.assertEqual(ww.control_grade({})["proof"], "NOT RUN")

    def test_auto_and_mcp(self):
        out = ww.auto_pipeline(copy.deepcopy(BUNDLE))
        self.assertEqual(out["findings"], 0)
        self.assertEqual(len(mcp_server.TOOLS), 324)
        for name in ("workflow_plan", "web2_authz", "web2_chain",
                     "web2_taint", "web2_sibling", "web2_oob",
                     "web2_control", "web2_auto"):
            self.assertIn(name, mcp_server.TOOLS)


if __name__ == "__main__":
    unittest.main()
