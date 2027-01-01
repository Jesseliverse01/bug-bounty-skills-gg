import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import mcp_server
import proof_harness as ph
H="b"*64
DUAL={"severity":"Critical","script_hash":"s","attack":{"script_hash":"s","runner":"harness","marker":"POC-CONFIRMED","exit_code":0,"output_hash":H},"control":{"script_hash":"s","runner":"harness","marker":"X","exit_code":2,"output_hash":H,"legitimate_request":True}}
class ProofTests(unittest.TestCase):
    def test_dual_confirmed_and_control_must_fail(self):
        self.assertEqual(ph.dual_run(DUAL)["verdict"],"confirmed")
        bad=dict(DUAL); bad["control"]=dict(DUAL["control"],exit_code=0,marker="POC-CONFIRMED")
        self.assertEqual(ph.dual_run(bad)["verdict"],"refuted")
        self.assertEqual(ph.dual_run({})["status"],"NOT RUN")
    def test_replay_review(self):
        self.assertEqual(ph.replay({"steps":["a"],"result":"confirmed","fresh_context":True,"tester_memory":False,"input":"written-steps","evidence_hash":H})["verdict"],"confirmed")
        out=ph.review({"claims":[{"class":"idor","sink":"/x","precondition":"auth","evidence_hash":H,"impact":"read","severity":"High"},{"class":"idor","sink":"/x","precondition":"auth","evidence_hash":H,"impact":"read"}]})
        self.assertEqual((len(out["kept"]),len(out["dropped"])),(1,1))
    def test_authz_egress_consent_checkpoint(self):
        self.assertEqual(ph.authz_pass({})["status"],"NOT RUN")
        self.assertEqual(ph.egress_plan({"scope_hosts":[],"rate_per_s":1})["verdict"],"rejected")
        self.assertEqual(ph.egress_plan({"scope_hosts":["example.com"],"rate_per_s":2})["status"],"NOT RUN")
        c=ph.consent({"target":"app.example.com","consent_1_target":"app.example.com","consent_2_target":"app.example.com","consent_1_checked":True,"consent_2_checked":True,"engagement_id":"eng-123","marker_installed":True})
        self.assertEqual(c["verdict"],"approved")
        self.assertEqual(ph.checkpoint({"stages":[{"status":"done"},{}],"spend_limit_usd":5,"time_limit_s":60})["coverage"],"1/2")
    def test_auto_and_mcp_count(self):
        self.assertEqual(ph.auto_pipeline({})["proof"],"NOT RUN")
        self.assertEqual(len(mcp_server.TOOLS), 275)
        self.assertNotIn("submit",mcp_server.TOOLS)
if __name__=="__main__": unittest.main()
