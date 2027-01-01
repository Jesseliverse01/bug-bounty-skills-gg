#!/usr/bin/env python3
"""Lab: proof harness fixtures, no target dialed."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))
import proof_harness as ph  # noqa: E402
H="a"*64
def main():
    dual=ph.dual_run({"severity":"High","script_hash":"s1","attack":{"script_hash":"s1","runner":"harness","marker":"POC-CONFIRMED","exit_code":0,"output_hash":H},"control":{"script_hash":"s1","runner":"harness","marker":"CONTROL","exit_code":1,"output_hash":H,"legitimate_request":True}})
    assert dual["verdict"]=="confirmed" and dual["claimed_severity"]=="High"
    assert ph.dual_run({})["status"]=="NOT RUN"
    assert ph.egress_plan({"scope_hosts":[],"rate_per_s":2})["verdict"]=="rejected"
    assert ph.consent({"target":"app.example.com"})["verdict"]=="blocked"
    auth=ph.authz_pass({"accounts":[{"tenant":"a","own_test_account":True},{"tenant":"b","own_test_account":True}],"routes":[{"path":"/x/{id}","methods":["GET"]}]})
    assert auth["denominator"]==3 and auth["not_run"]==3
    print("proof-harness lab PASS"); return 0
if __name__=="__main__": sys.exit(main())
