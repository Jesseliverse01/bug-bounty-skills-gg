#!/usr/bin/env python3
"""Lab: six priority updates end to end on fixtures."""
import json
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "machine"))
import priority_updates as pu

def main():
    scaffold = pu.fork_scaffold({"contract": "Vault",
                                 "block_number": 19000000})
    grade = pu.fork_grade({"block_number": 19000000,
        "exploit": {"exit_code": 0, "delta": 10,
                    "output_hash": "h"},
        "negative_control": {"exit_code": 0, "delta": 0}})
    cases = [{"id": "c1", "source_url": "https://example.com/a",
              "disclosed_date": "2026-01-01",
              "class": "reentrancy", "severity": "critical"}]
    blind = pu.blind_score([["c1"]] * 3, cases)
    seeds = pu.parser_fuzz_seeds(6)
    diff = pu.upstream_differential(
        {"consensus/xmss.go": "a"}, {})
    corpus = pu.living_corpus({"platform": [
        {"class": "idor", "area": "api", "title": "IDOR",
         "seen_at": "2026-12-01"}]}, today="2026-12-30")
    blood = pu.blood_plan({"allowlist_hosts": ["example.com"]})
    outcomes = pu.real_outcomes([
        {"program": "A", "class": "idor", "verdict": "paid"},
        {"program": "B", "class": "xss", "verdict": "in-review"}])
    ok = (scaffold["verdict"] == "scaffold"
          and grade["verdict"] == "proven"
          and blind["denominator"] == 1
          and seeds["count"] == 6
          and diff["high_priority"] == ["consensus/xmss.go"]
          and corpus["verdict"] == "ready"
          and blood["validation"]["verdict"] == "valid"
          and outcomes["denominator"] == 1)
    print(json.dumps({"lab": "priority-updates",
                      "verdict": "PASS" if ok else "FAIL",
                      "fork": grade["verdict"],
                      "blind": blind["verdict"],
                      "corpus": corpus["count"]}, indent=2))
    return 0 if ok else 1

if __name__ == "__main__":
    raise SystemExit(main())
